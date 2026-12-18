// SPDX-FileCopyrightText: 2026 Ovation S.r.l. <dev@novamira.ai>
// SPDX-License-Identifier: AGPL-3.0-or-later

import { spawn } from "node:child_process";
import { sep } from "node:path";
import { fileURLToPath } from "node:url";
import process from "node:process";
import {
  findOnWindowsPath,
  windowsSystemProgram,
} from "../config/windows-programs.js";
import { CliError } from "../errors.js";
import { DEFAULT_REGISTRY, PACKAGE_NAME } from "./registry.js";

export interface InstallCommand {
  readonly command: string;
  readonly args: readonly string[];
  /** Run through the system shell: Windows starts a .cmd shim no other way. */
  readonly shell?: boolean;
}

/** What a shell passes on as one argument, unchanged and without quoting. */
const SHELL_SAFE_ARGUMENT = /^[A-Za-z0-9@._:/=+~-]+$/;

export interface InstallRunner {
  run(
    command: InstallCommand,
    onOutput: (chunk: string) => void,
  ): Promise<number>;
}

/**
 * Choose the package manager that owns this installation. The npm global
 * install used by the documented installers is the default; a Bun global
 * install is detected from the running module path. The registry that was
 * consulted for the version is passed through so the installed artifact comes
 * from the same registry, whatever the package manager is configured with.
 */
export function installCommandFor(
  version: string,
  modulePath: string = fileURLToPath(import.meta.url),
  registry: string = DEFAULT_REGISTRY,
  platform: string = process.platform,
): InstallCommand {
  const specifier = `${PACKAGE_NAME}@${version}`;
  const bunGlobal = `${sep}.bun${sep}install${sep}global${sep}`;
  if (modulePath.includes(bunGlobal))
    return {
      command: "bun",
      args: ["add", "--global", "--registry", registry, specifier],
    };
  const args = [
    "install",
    "--global",
    "--ignore-scripts",
    "--registry",
    registry,
    specifier,
  ];
  if (platform !== "win32") return { command: "npm", args };
  // Windows resolves npm through a .cmd shim, which Node only starts through
  // the shell. Nothing is quoted there, so every argument has to be plain.
  if (!args.every((argument) => SHELL_SAFE_ARGUMENT.test(argument)))
    throw new CliError(
      "usage_error",
      `The package registry URL cannot be passed to npm from here. Install ${specifier} from that registry by hand instead.`,
    );
  return { command: "npm.cmd", args, shell: true };
}

/** How the operating system is asked to start an install command. */
export interface InstallSpawn {
  readonly file: string;
  readonly args: readonly string[];
  /** Pass the arguments to Windows exactly as written, without requoting. */
  readonly verbatim: boolean;
  readonly environment?: NodeJS.ProcessEnv;
}

function notFound(command: string): CliError {
  return new CliError(
    "usage_error",
    `${command} is required to update the CLI but was not found in PATH.`,
  );
}

/**
 * Turn an install command into the process to start. On Windows nothing is
 * started by bare name, because Windows would look in the current directory
 * first (see `windows-programs.ts`):
 *
 * - A `.cmd` shim needs cmd.exe. cmd.exe is named by full path and given
 *   `NoDefaultCurrentDirectoryInExePath`, which stops it from looking for the
 *   shim in the current directory. The command line is the one Node's own
 *   `shell` option would build.
 * - An executable is found on PATH and started by full path.
 */
export function installSpawnFor(
  command: InstallCommand,
  platform: NodeJS.Platform = process.platform,
  environment: NodeJS.ProcessEnv = process.env,
  isFile?: (path: string) => boolean,
): InstallSpawn {
  if (platform !== "win32")
    return { file: command.command, args: command.args, verbatim: false };
  if (command.shell === true)
    return {
      file: windowsSystemProgram("cmd.exe", environment),
      // The shell takes one command line: its arguments were checked to need no quoting.
      args: [
        "/d",
        "/s",
        "/c",
        `"${[command.command, ...command.args].join(" ")}"`,
      ],
      verbatim: true,
      environment: { ...environment, NoDefaultCurrentDirectoryInExePath: "1" },
    };
  const file = findOnWindowsPath(`${command.command}.exe`, environment, isFile);
  if (file === undefined) throw notFound(command.command);
  return { file, args: command.args, verbatim: false };
}

export class SpawnInstallRunner implements InstallRunner {
  constructor(private readonly timeoutMs = 300_000) {}

  async run(
    command: InstallCommand,
    onOutput: (chunk: string) => void,
  ): Promise<number> {
    const start = installSpawnFor(command);
    return new Promise<number>((resolve, reject) => {
      const child = spawn(start.file, [...start.args], {
        windowsHide: true,
        windowsVerbatimArguments: start.verbatim,
        stdio: ["ignore", "pipe", "pipe"],
        ...(start.environment === undefined ? {} : { env: start.environment }),
      });
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill();
      }, this.timeoutMs);
      for (const stream of [child.stdout, child.stderr])
        stream.on("data", (chunk: Buffer) => {
          onOutput(chunk.toString("utf8"));
        });
      child.once("error", (error: NodeJS.ErrnoException) => {
        clearTimeout(timer);
        reject(
          error.code === "ENOENT"
            ? notFound(command.command)
            : new CliError(
                "internal_error",
                `${command.command} could not be started.`,
                { cause: error },
              ),
        );
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        if (timedOut)
          reject(
            new CliError(
              "network_error",
              `${command.command} did not finish within ${String(this.timeoutMs)} ms.`,
              { retryable: true },
            ),
          );
        else resolve(code ?? 1);
      });
    });
  }
}

export interface SelfUpdateResult {
  readonly updated: boolean;
  readonly from: string;
  readonly to: string;
  readonly command: string;
}

/** Install the requested published version with the detected package manager. */
export async function installVersion(
  currentVersion: string,
  targetVersion: string,
  runner: InstallRunner,
  onOutput: (chunk: string) => void,
  modulePath?: string,
  registry: string = DEFAULT_REGISTRY,
): Promise<SelfUpdateResult> {
  const command = installCommandFor(
    targetVersion,
    modulePath ?? fileURLToPath(import.meta.url),
    registry,
  );
  const printable = [command.command, ...command.args].join(" ");
  const seen = { permissionDenied: false };
  const code = await runner.run(command, (chunk) => {
    if (chunk.includes("EACCES")) seen.permissionDenied = true;
    onOutput(chunk);
  });
  if (code !== 0 && seen.permissionDenied && command.command !== "bun")
    throw new CliError(
      "usage_error",
      "npm cannot write to its global folder as the current user (EACCES). " +
        'Point npm at a folder in your home directory with `npm config set prefix "$HOME/.npm-global"`, ' +
        "add $HOME/.npm-global/bin to the front of PATH in your shell profile, open a new terminal, " +
        "and run `novamira update` again. Do not run the update with sudo.",
    );
  if (code !== 0)
    throw new CliError(
      "internal_error",
      `${printable} exited with status ${String(code)}.`,
    );
  return {
    updated: true,
    from: currentVersion,
    to: targetVersion,
    command: printable,
  };
}
