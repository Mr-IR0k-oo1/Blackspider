import os
import time
import base64

LOG_DIR = "/honeypot/logs"
CMD_FILE = os.path.join(LOG_DIR, "commands.log")
SYS_FILE = os.path.join(LOG_DIR, "syscalls.log")

OUTPUT_DIR = "/agent/output"
CMD_OUTPUT = os.path.join(OUTPUT_DIR, "clean_commands.log")
SYS_OUTPUT = os.path.join(OUTPUT_DIR, "clean_syscalls.log")

os.makedirs(OUTPUT_DIR, exist_ok=True)

def decode_if_encoded(cmd):
    cmd = cmd.strip()

    try:
        decoded = base64.b64decode(cmd).decode("utf-8")
        if decoded.isprintable():
            return decoded
    except:
        pass

    try:
        decoded = bytes.fromhex(cmd).decode("utf-8")
        if decoded.isprintable():
            return decoded
    except:
        pass

    return cmd


def extract_command(line):
    if "|" not in line:
        return None
    return line.rsplit("|", 1)[-1].strip()


cmd_position = 0
sys_position = 0

print("[+] Command Cleaner Running")

while True:

    # Process Commands
    if os.path.exists(CMD_FILE):
        with open(CMD_FILE, "r") as f:
            f.seek(cmd_position)
            lines = f.readlines()
            cmd_position = f.tell()

            for line in lines:
                command = extract_command(line)
                if command:
                    clean = decode_if_encoded(command)
                    with open(CMD_OUTPUT, "a") as out:
                        out.write(clean + "\n")

    # Process Syscalls
    if os.path.exists(SYS_FILE):
        with open(SYS_FILE, "r") as f:
            f.seek(sys_position)
            lines = f.readlines()
            sys_position = f.tell()

            for line in lines:
                syscall = line.strip()
                if syscall:
                    with open(SYS_OUTPUT, "a") as out:
                        out.write(syscall + "\n")

    time.sleep(0.5)
