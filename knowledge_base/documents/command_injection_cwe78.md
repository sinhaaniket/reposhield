---
title: OS Command Injection Defense Cheat Sheet
source: OWASP Cheat Sheet Series (https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
category: injection
cwe_id: CWE-78
ecosystem: general
---

# OS Command Injection Defense (CWE-78)

OS command injection occurs when applications construct shell commands with untrusted input, such as `subprocess.run(..., shell=True)`, `os.system()`, or Node.js `child_process.exec()`. Attackers can inject metacharacters (`;`, `&&`, `|`, backticks) to execute arbitrary commands.

## Primary Defenses
1. **Avoid the Shell:** Always pass commands as an explicit list of arguments with `shell=False` in Python (`subprocess.run(["tool", "--flag", arg], shell=False)`) or use `execFile`/`spawn` with `shell: false` in Node.js.
2. **Prefer Built-in Library APIs:** Replace shell invocations (e.g., `rm`, `cp`, `curl`) with native library APIs (`pathlib`, `shutil`, `httpx`).
3. **Strict Allow-listing & Separation:** If passing filenames or options starting with `-`, pass `--` before positional arguments to prevent option injection.
4. **Least Privilege & Isolation:** Execute untrusted workloads with minimal environment variables, resource limits, and timeouts.
