// SPDX-FileCopyrightText: 2026 Ovation S.r.l. <dev@novamira.ai>
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { BackendUnavailableError } from "../dist/auth/command-executor.js";
import { createCredentialStore } from "../dist/auth/credential-store.js";
import {
  credentialAccount,
  FileCredentialBackend,
} from "../dist/auth/credentials.js";
import {
  UnixFileSecurity,
  WindowsFileSecurity,
} from "../dist/config/file-security.js";
import { ProfileLockManager } from "../dist/config/lock.js";
import { platformPaths } from "../dist/config/paths.js";
import { powerShellExecutable } from "../dist/config/windows-programs.js";
import { redact } from "../dist/output/redact.js";

const target = { profileName: "production", origin: "https://example.test" };
const first = {
  version: 1,
  accessToken: "access-secret-one",
  refreshToken: "refresh-secret-one",
  scope: "mcp",
  expiresAt: "2026-07-20T15:00:00.000Z",
};
const second = {
  ...first,
  accessToken: "access-secret-two",
  refreshToken: "refresh-secret-two",
};

test("file credentials distinguish missing paths from unsafe ACLs and checker failures", async () => {
  const root = await mkdtemp(join(tmpdir(), "novamira-absent-"));
  const path = join(root, "v1", "account.json");
  let calls = 0;
  let code = 1;
  let disappear = false;
  const security = new WindowsFileSecurity({
    run: async () => {
      calls += 1;
      if (disappear) await rm(path);
      return code;
    },
  });
  const backend = new FileCredentialBackend(root, security);
  try {
    assert.equal(await backend.read("account"), undefined);
    await mkdir(join(root, "v1"));
    assert.equal(await backend.read("account"), undefined);
    assert.equal(calls, 0);
    await writeFile(path, JSON.stringify(first));
    await assert.rejects(
      backend.read("account"),
      /powershell.exe exited with status 1/,
    );
    code = 3;
    await assert.rejects(backend.read("account"), { code: "auth_required" });
    code = 0;
    assert.deepEqual(JSON.parse(await backend.read("account")), first);
    code = 1;
    disappear = true;
    assert.equal(await backend.read("account"), undefined);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

async function state() {
  const root = await mkdtemp(join(tmpdir(), "novamira-credentials-"));
  const paths = platformPaths({ NOVAMIRA_HOME: root }, "linux", root);
  const security = new UnixFileSecurity();
  const locks = new ProfileLockManager(paths.stateDir, security);
  return { root, paths, security, locks };
}

test("owner-only file fallback atomically replaces, reads, deletes, and fails closed on corruption", async () => {
  const current = await state();
  const warnings = [];
  try {
    const store = await createCredentialStore(
      current.paths.credentialsDir,
      current.locks,
      current.security,
      {
        preference: "file",
        onWarning: (warning) => warnings.push(warning),
      },
    );
    await store.replace(target, first);
    assert.deepEqual(await store.read(target), first);
    const otherProfile = { ...target, profileName: "staging" };
    const otherOrigin = { ...target, origin: "https://other.example.test" };
    await store.replace(otherProfile, {
      ...first,
      accessToken: "profile-secret",
    });
    await store.replace(otherOrigin, {
      ...first,
      accessToken: "origin-secret",
    });
    assert.equal(
      (await store.read(otherProfile)).accessToken,
      "profile-secret",
    );
    assert.equal((await store.read(otherOrigin)).accessToken, "origin-secret");
    assert.equal(
      new Set([target, otherProfile, otherOrigin].map(credentialAccount)).size,
      3,
    );
    await store.replace(target, second);
    assert.deepEqual(await store.read(target), second);
    assert.equal(warnings.length, 1);
    assert.equal(store.diagnostic().osBackedEncryption, false);

    const path = join(
      current.paths.credentialsDir,
      "v1",
      `${credentialAccount(target)}.json`,
    );
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    assert.equal(
      (await stat(join(current.paths.credentialsDir, "v1"))).mode & 0o777,
      0o700,
    );
    assert.doesNotMatch(
      await readFile(join(current.root, "config.json"), "utf8").catch(() => ""),
      /Token/,
    );

    await writeFile(path, '{"accessToken":"must-not-leak"}', { mode: 0o600 });
    await assert.rejects(store.read(target), (error) => {
      assert.equal(error.code, "auth_required");
      assert.doesNotMatch(JSON.stringify(error), /must-not-leak/);
      return true;
    });
    await store.delete(target);
    assert.equal(await store.read(target), undefined);
    assert.equal(
      (await store.read(otherProfile)).accessToken,
      "profile-secret",
    );
    assert.equal((await store.read(otherOrigin)).accessToken, "origin-secret");
  } finally {
    await rm(current.root, { recursive: true, force: true });
  }
});

test("backend selection prefers an available OS service, passes secrets only on stdin, and falls back when unavailable", async () => {
  const current = await state();
  try {
    let stored;
    const calls = [];
    const executor = {
      execute: async (command, args, stdin = "") => {
        calls.push({ command, args, stdin });
        // Ubuntu's secret-tool prints usage and exits 2 with no arguments.
        if (args.length === 0) return { code: 2, stdout: "" };
        if (args[0] === "store") {
          stored = stdin;
          return { code: 0, stdout: "" };
        }
        if (args[0] === "lookup")
          return {
            code: stored === undefined ? 1 : 0,
            stdout: `${stored ?? ""}\n`,
          };
        if (args[0] === "clear") {
          stored = undefined;
          return { code: 0, stdout: "" };
        }
        return { code: 1, stdout: "" };
      },
    };
    const keychain = await createCredentialStore(
      current.paths.credentialsDir,
      current.locks,
      current.security,
      {
        platform: "linux",
        executor,
      },
    );
    assert.deepEqual(calls[0], {
      command: "secret-tool",
      args: [],
      stdin: "",
    });
    await keychain.replace(target, first);
    assert.deepEqual(await keychain.read(target), first);
    assert.equal(keychain.diagnostic().backend, "linux-secret-service");
    assert.equal(keychain.diagnostic().osBackedEncryption, true);
    assert.doesNotMatch(
      JSON.stringify(calls.map(({ args }) => args)),
      /access-secret|refresh-secret/,
    );
    assert.match(
      calls.find(({ args }) => args[0] === "store").stdin,
      /access-secret-one/,
    );
    await keychain.delete(target);

    const unavailable = {
      execute: async () => Promise.reject(new BackendUnavailableError()),
    };
    const fallback = await createCredentialStore(
      current.paths.credentialsDir,
      current.locks,
      current.security,
      {
        platform: "linux",
        executor: unavailable,
      },
    );
    assert.equal(fallback.diagnostic().backend, "file");

    assert.deepEqual(
      redact(
        { authorization: "Bearer access-secret-one", codeVerifier: "verifier" },
        ["access-secret-one"],
      ),
      {
        authorization: "[REDACTED]",
        codeVerifier: "[REDACTED]",
      },
    );
  } finally {
    await rm(current.root, { recursive: true, force: true });
  }
});

test("macOS keychain backend stores long secrets without truncation or emptying", async () => {
  const current = await state();
  try {
    // A realistic credential: the access token is a JWT, so the serialized
    // record is well over 128 bytes — the point where security's interactive
    // password prompt (readpassphrase) truncates. Guards against BOTH the
    // empty-write and the 128-byte-truncation regressions.
    const longToken = {
      version: 1,
      accessToken: `header.${"payloadsegment".repeat(30)}.signature`,
      refreshToken: "refresh-secret-one",
      scope: "mcp",
      expiresAt: "2026-07-20T15:00:00.000Z",
    };
    let stored;
    // Faithful stand-in for macOS `security add-generic-password`:
    //   - `-w <value>` inline  -> stores the value verbatim, no length limit.
    //   - `-w` with no inline value -> interactive readpassphrase prompt, which
    //     reads from stdin and truncates each line at 128 bytes. That is the
    //     only path a stdin-based backend could take, and it corrupts long
    //     secrets — so this mock refuses to store more than 128 bytes that way.
    const PROMPT_CAP = 128;
    const executor = {
      execute: async (command, args, stdin = "") => {
        if (args[0] === "help") return { code: 0, stdout: "" };
        if (args[0] === "add-generic-password") {
          const flagIndex = args.indexOf("-w");
          const inlineValue = args[flagIndex + 1];
          if (inlineValue !== undefined) {
            stored = inlineValue;
          } else {
            const [password, confirmation] = stdin
              .split("\n")
              .map((line) => line.slice(0, PROMPT_CAP));
            stored = password && password === confirmation ? password : "";
          }
          return { code: 0, stdout: "" };
        }
        if (args[0] === "find-generic-password") {
          if (stored === undefined) return { code: 44, stdout: "" };
          return { code: 0, stdout: `${stored}\n` };
        }
        if (args[0] === "delete-generic-password") {
          stored = undefined;
          return { code: 0, stdout: "" };
        }
        return { code: 1, stdout: "" };
      },
    };
    const keychain = await createCredentialStore(
      current.paths.credentialsDir,
      current.locks,
      current.security,
      {
        platform: "darwin",
        executor,
      },
    );
    await keychain.replace(target, longToken);
    assert.equal(keychain.diagnostic().backend, "macos-keychain");
    assert.notEqual(stored, "", "secret must not be stored empty");
    assert.equal(
      stored,
      JSON.stringify(longToken),
      "secret must be stored in full, not truncated",
    );
    assert.deepEqual(await keychain.read(target), longToken);
    await keychain.replace(target, second);
    assert.deepEqual(await keychain.read(target), second);
    await keychain.delete(target);
    assert.equal(await keychain.read(target), undefined);
  } finally {
    await rm(current.root, { recursive: true, force: true });
  }
});

test("the Windows credential backend stores realistic tokens within the credential blob limit", async () => {
  const current = await state();
  try {
    const windowsSizedRecord = {
      ...first,
      accessToken: "a".repeat(733),
      refreshToken: "r".repeat(798),
    };
    assert.equal(JSON.stringify(windowsSizedRecord).length, 1632);
    const records = new Map();
    // Faithful stand-in for `powershell.exe -Command`: $args is never populated,
    // so the mock reads the action and target only from the script text. It
    // also enforces CRED_MAX_CREDENTIAL_BLOB_SIZE exactly as CredWriteW does.
    const executor = {
      execute: async (command, args, stdin = "") => {
        assert.equal(command, powerShellExecutable());
        assert.deepEqual(args.slice(0, 5), [
          "-NoProfile",
          "-NonInteractive",
          "-ExecutionPolicy",
          "Bypass",
          "-Command",
        ]);
        assert.equal(
          args.length,
          6,
          "trailing values are appended to the command text, not bound to $args",
        );
        const script = args[5];
        assert.doesNotMatch(script, /\$args\[/);
        assert.match(script, /\}\nelseif\(/);
        assert.match(script, /\}\nelse\{/);
        assert.doesNotMatch(script, /\};(?:elseif|else)\b/);
        const action = /\$action='([a-z]+)'/.exec(script)?.[1];
        const target = /\$target='([^']+)'/.exec(script)?.[1];
        assert.ok(action, `script must inline its action: ${script}`);
        assert.ok(target, `script must inline its target: ${script}`);
        if (action === "write") {
          const encoding = script.includes("Encoding.UTF8.GetBytes(secret)")
            ? "utf8"
            : "utf16le";
          if (Buffer.byteLength(stdin, encoding) > 2560)
            return { code: 1, stdout: "" };
          records.set(target, stdin);
          return { code: 0, stdout: "" };
        }
        if (action === "read")
          return {
            code: 0,
            stdout: records.get(target) ?? "__NOVAMIRA_NOT_FOUND__\n",
          };
        records.delete(target);
        return { code: 0, stdout: "" };
      },
    };
    const keychain = await createCredentialStore(
      current.paths.credentialsDir,
      current.locks,
      current.security,
      { platform: "win32", executor, isFile: () => true },
    );
    assert.equal(keychain.diagnostic().backend, "windows-credential-manager");
    await keychain.replace(target, windowsSizedRecord);
    assert.deepEqual(await keychain.read(target), windowsSizedRecord);
    await keychain.replace(target, second);
    assert.deepEqual(await keychain.read(target), second);
    await keychain.delete(target);
    assert.equal(await keychain.read(target), undefined);
    // The secret record travels on stdin only.
    assert.equal(records.size, 0);
  } finally {
    await rm(current.root, { recursive: true, force: true });
  }
});

test("choosing the Windows credential backend starts no process", async () => {
  const current = await state();
  try {
    // Starting powershell.exe only to learn that it starts costs as much as a
    // real credential read. Its presence on disk answers the same question.
    const started = [];
    const executor = {
      execute: async (command, args) => {
        started.push([command, args]);
        return { code: 0, stdout: "" };
      },
    };
    const probed = [];
    const available = await createCredentialStore(
      current.paths.credentialsDir,
      current.locks,
      current.security,
      {
        platform: "win32",
        executor,
        isFile: (path) => {
          probed.push(path);
          return true;
        },
      },
    );
    assert.equal(available.diagnostic().backend, "windows-credential-manager");
    assert.deepEqual(probed, [powerShellExecutable()]);

    const missing = await createCredentialStore(
      current.paths.credentialsDir,
      current.locks,
      current.security,
      { platform: "win32", executor, isFile: () => false },
    );
    assert.equal(missing.diagnostic().backend, "file");
    assert.deepEqual(started, []);
  } finally {
    await rm(current.root, { recursive: true, force: true });
  }
});
