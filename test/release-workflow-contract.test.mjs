// SPDX-FileCopyrightText: 2026 Ovation S.r.l. <dev@novamira.ai>
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

test("a verified npm publication creates a generated GitHub release", async () => {
  const workflow = await readFile(".github/workflows/release.yml", "utf8");
  const releaseJob = workflow.slice(workflow.indexOf("  github-release:"));

  assert.match(workflow, /^permissions:\n  contents: read$/m);
  assert.match(releaseJob, /^  github-release:\n    needs: publish$/m);
  assert.match(releaseJob, /^    permissions:\n      contents: write$/m);
  assert.match(releaseJob, /gh release create "\$GITHUB_REF_NAME"/);
  assert.match(releaseJob, /--verify-tag/);
  assert.match(releaseJob, /--generate-notes/);
});

test("publication verification outwaits slow registry propagation", async () => {
  const workflow = await readFile(".github/workflows/release.yml", "utf8");
  const budget = workflow.match(/^ +timeout=(\d+)$/m);
  const interval = workflow.match(/^ +interval=(\d+)$/m);

  assert.ok(budget, "the verification step declares a wait budget");
  assert.ok(interval, "the verification step declares a poll interval");
  assert.ok(
    Number(budget[1]) >= 900,
    "npm has taken more than five minutes to serve a published tarball",
  );
  assert.ok(Number(interval[1]) >= 5);
  assert.ok(Number(interval[1]) < Number(budget[1]));

  // The reported budget reads from the same value the loop waits on, so a
  // future change cannot leave the failure message claiming a stale duration.
  assert.match(workflow, /deadline=\$\(\(SECONDS \+ timeout\)\)/);
  assert.match(workflow, /within \$timeout seconds/);
});

async function runUnixInstaller(
  environment = {},
  { readOnlyGlobal = false } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "novamira-installer-"));
  const bin = join(root, "mock-bin");
  const npmRoot = join(root, "npm");
  const log = join(root, "npx.log");
  await mkdir(join(npmRoot, "bin"), { recursive: true });
  await mkdir(join(npmRoot, "node_modules/@novamira/cli/skills/novamira"), {
    recursive: true,
  });
  await writeFile(
    join(npmRoot, "node_modules/@novamira/cli/skills/novamira/SKILL.md"),
    "test",
  );
  await mkdir(bin);

  const commands = {
    node: `#!/bin/sh
if [ "$1" = "-p" ]; then
  printf '%s\\n' '${environment.FAKE_NODE_VERSION ?? "22.20.0"}'
fi
`,
    npm: `#!/bin/sh
if [ "$1 $2" = "prefix --global" ]; then
  printf '%s\\n' '${npmRoot}'
elif [ "$1 $2" = "root --global" ]; then
  printf '%s\\n' '${join(npmRoot, "node_modules")}'
fi
`,
    npx: `#!/bin/sh
printf '%s\\n' "$*" >>'${log}'
`,
    [join(npmRoot, "bin/novamira")]: "#!/bin/sh\nexit 0\n",
  };
  for (const [name, contents] of Object.entries(commands)) {
    const path = name.includes("/") ? name : join(bin, name);
    await writeFile(path, contents);
    await chmod(path, 0o755);
  }

  const readOnlyDirectories = [
    join(npmRoot, "node_modules/@novamira/cli"),
    join(npmRoot, "bin"),
  ];
  if (readOnlyGlobal)
    for (const directory of readOnlyDirectories) await chmod(directory, 0o555);

  const result = spawnSync("/bin/sh", ["install.sh"], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: { ...process.env, PATH: bin, ...environment },
  });
  const npxLog = await readFile(log, "utf8").catch(() => "");
  for (const directory of readOnlyDirectories) await chmod(directory, 0o755);
  await rm(root, { recursive: true, force: true });
  return { ...result, npxLog };
}

test("the Unix installer supports an unattended agent selection", async () => {
  const result = await runUnixInstaller({ NOVAMIRA_AGENT: "opencode" });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.npxLog, /--agent opencode --yes\n$/);
});

test("the Unix installer pins the skills package that knows current agents", async () => {
  const result = await runUnixInstaller({ NOVAMIRA_AGENT: "grok" });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.npxLog, /^--yes skills@1\.11\.0 add /);
});

test("the Unix installer requires the Node.js version the skills package needs", async () => {
  for (const version of ["21.7.3", "22.19.0"]) {
    const result = await runUnixInstaller({
      NOVAMIRA_AGENT: "opencode",
      FAKE_NODE_VERSION: version,
    });
    assert.equal(result.status, 1);
    assert.match(
      result.stderr,
      new RegExp(
        `Node\\.js 22\\.20 or newer is required \\(found v${version.replaceAll(".", "\\.")}\\)`,
      ),
    );
  }
  for (const version of ["22.20.0", "23.0.0", "26.10.0"]) {
    const result = await runUnixInstaller({
      NOVAMIRA_SKIP_SKILL: "1",
      FAKE_NODE_VERSION: version,
    });
    assert.equal(result.status, 0, result.stderr);
  }
});

test(
  "the Unix installer explains a global npm folder it cannot write to",
  { skip: process.getuid?.() === 0 && "root can write to read-only folders" },
  async () => {
    const result = await runUnixInstaller(
      { NOVAMIRA_SKIP_SKILL: "1" },
      { readOnlyGlobal: true },
    );

    assert.equal(result.status, 1);
    assert.doesNotMatch(result.stdout, /Installing @novamira\/cli/);
    assert.match(
      result.stderr,
      /npm cannot write to .*@novamira\/cli as the current user/,
    );
    assert.match(result.stderr, /npm config set prefix "\$HOME\/\.npm-global"/);
    assert.match(result.stderr, /Do not run the installer with sudo/);
  },
);

test("the Unix installer can skip skill installation", async () => {
  const result = await runUnixInstaller({ NOVAMIRA_SKIP_SKILL: "1" });

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.npxLog, "");
  assert.match(result.stdout, /Skipping Novamira agent skill installation/);
});

test("the Unix installer reports non-interactive skill requirements", async () => {
  const result = await runUnixInstaller();

  assert.equal(result.status, 1);
  assert.match(result.stderr, /set NOVAMIRA_AGENT.*NOVAMIRA_SKIP_SKILL=1/);
  assert.doesNotMatch(result.stderr, /cannot open \/dev\/tty/);
});
