//! Sentence embeddings with candle.
//!
//! Loads a locally saved SentenceTransformer BERT model (e.g. all-MiniLM-L6-v2)
//! and reproduces its pipeline: tokenize → BERT → pooling → optional L2 normalize.
//! Pooling, normalization and max sequence length are read from the model's own
//! sentence-transformers config files, so the vectors match what the
//! classifier was trained on.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::bert::{BertModel, Config};
use serde::Deserialize;
use tokenizers::{Tokenizer, TruncationParams};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pooling {
    Mean,
    Cls,
}

#[derive(Deserialize, Default)]
struct PoolingConfig {
    #[serde(default)]
    pooling_mode_cls_token: bool,
}

#[derive(Deserialize)]
struct SentenceBertConfig {
    max_seq_length: Option<usize>,
}

#[derive(Deserialize)]
struct Module {
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    path: String,
}

pub struct EmbeddingModel {
    model: BertModel,
    tokenizer: Tokenizer,
    device: Device,
    pooling: Pooling,
    normalize: bool,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

impl EmbeddingModel {
    pub fn load(dir: &Path) -> Result<Self> {
        let device = Device::Cpu;

        let config: Config = read_json(&dir.join("config.json"))?;

        let max_len = Self::read_max_seq_len(dir, &config);

        let mut tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| anyhow!("loading {}: {e}", dir.join("tokenizer.json").display()))?;
        tokenizer
            .with_truncation(Some(TruncationParams { max_length: max_len, ..Default::default() }))
            .map_err(|e| anyhow!("configuring truncation: {e}"))?;
        tokenizer.with_padding(None);

        let (pooling, normalize) = Self::read_pipeline(dir)?;

        let safetensors = dir.join("model.safetensors");
        let vb = if safetensors.exists() {
            // SAFETY: the file is memory-mapped read-only and must not be modified
            // while the agent runs; model artifacts are static once deployed.
            unsafe { VarBuilder::from_mmaped_safetensors(&[safetensors], DType::F32, &device)? }
        } else {
            let pth = dir.join("pytorch_model.bin");
            if !pth.exists() {
                bail!("no model.safetensors or pytorch_model.bin in {}", dir.display());
            }
            VarBuilder::from_pth(pth, DType::F32, &device)?
        };
        let model = BertModel::load(vb, &config).context("loading BERT weights")?;

        Ok(Self { model, tokenizer, device, pooling, normalize })
    }

    pub fn read_max_seq_len(dir: &Path, config: &Config) -> usize {
        read_json::<SentenceBertConfig>(&dir.join("sentence_bert_config.json"))
            .ok()
            .and_then(|c| c.max_seq_length)
            .unwrap_or(config.max_position_embeddings)
    }

    /// Reads `modules.json` and the pooling config. Models saved without
    /// sentence-transformers metadata fall back to mean pooling, no normalize.
    pub fn read_pipeline(dir: &Path) -> Result<(Pooling, bool)> {
        let Ok(modules) = read_json::<Vec<Module>>(&dir.join("modules.json")) else {
            return Ok((Pooling::Mean, false));
        };
        let normalize = modules.iter().any(|m| m.ty.ends_with(".Normalize"));
        let pooling = match modules.iter().find(|m| m.ty.ends_with(".Pooling")) {
            Some(m) => {
                let cfg: PoolingConfig = read_json(&dir.join(&m.path).join("config.json")).unwrap_or_default();
                if cfg.pooling_mode_cls_token { Pooling::Cls } else { Pooling::Mean }
            }
            None => Pooling::Mean,
        };
        Ok((pooling, normalize))
    }

    pub fn encode(&self, text: &str) -> Result<Vec<f32>> {
        let enc = self.tokenizer.encode(text, true).map_err(|e| anyhow!("tokenizing: {e}"))?;
        let ids = Tensor::new(enc.get_ids(), &self.device)?.unsqueeze(0)?;
        let type_ids = Tensor::new(enc.get_type_ids(), &self.device)?.unsqueeze(0)?;
        let mask = Tensor::new(enc.get_attention_mask(), &self.device)?.unsqueeze(0)?;

        let hidden = self.model.forward(&ids, &type_ids, Some(&mask))?; // [1, seq, dim]
        let hidden = hidden.squeeze(0)?.to_vec2::<f32>()?;
        let mask: Vec<f32> = enc.get_attention_mask().iter().map(|&m| m as f32).collect();

        let mut v = pool(&hidden, &mask, self.pooling);
        if self.normalize {
            l2_normalize(&mut v);
        }
        Ok(v)
    }
}

/// Pools token vectors `[seq][dim]` into one sentence vector.
pub fn pool(hidden: &[Vec<f32>], mask: &[f32], pooling: Pooling) -> Vec<f32> {
    let dim = hidden.first().map_or(0, Vec::len);
    match pooling {
        Pooling::Cls => hidden.first().cloned().unwrap_or_default(),
        Pooling::Mean => {
            let mut sum = vec![0f32; dim];
            for (tok, &m) in hidden.iter().zip(mask) {
                for (s, &x) in sum.iter_mut().zip(tok) {
                    *s += x * m;
                }
            }
            // sentence-transformers clamps the token count to 1e-9.
            let count = mask.iter().sum::<f32>().max(1e-9);
            sum.into_iter().map(|s| s / count).collect()
        }
    }
}

/// In-place L2 normalization, matching `torch.nn.functional.normalize` (eps 1e-12).
pub fn l2_normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
    v.iter_mut().for_each(|x| *x /= norm);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mean_pooling_ignores_masked_tokens() {
        let hidden = vec![vec![1.0, 2.0], vec![3.0, 4.0], vec![100.0, 100.0]];
        assert_eq!(pool(&hidden, &[1.0, 1.0, 0.0], Pooling::Mean), vec![2.0, 3.0]);
    }

    #[test]
    fn cls_pooling_takes_first_token() {
        let hidden = vec![vec![1.0, 2.0], vec![3.0, 4.0]];
        assert_eq!(pool(&hidden, &[1.0, 1.0], Pooling::Cls), vec![1.0, 2.0]);
    }

    #[test]
    fn normalizes_to_unit_length() {
        let mut v = vec![3.0, 4.0];
        l2_normalize(&mut v);
        assert_eq!(v, vec![0.6, 0.8]);

        let mut zero = vec![0.0, 0.0];
        l2_normalize(&mut zero);
        assert_eq!(zero, vec![0.0, 0.0]);
    }
}
