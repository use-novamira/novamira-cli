// SPDX-FileCopyrightText: 2026 Ovation S.r.l. <dev@novamira.ai>
// SPDX-License-Identifier: AGPL-3.0-or-later

import { statSync } from "node:fs";
import { win32 } from "node:path";

// Windows resolves a bare program name against the current directory before
// PATH, both when Node starts a process directly and when cmd.exe does. A name
// alone would therefore start whatever file of that name sits in the folder
// the command is run from. Every Windows program this CLI starts is named by
// full path instead: the ones that ship with Windows from the Windows
// directory, the ones the user installed from PATH.

type WindowsEnvironment = Readonly<Record<string, string | undefined>>;

const DEFAULT_WINDOWS_ROOT = "C:\\Windows";
// A drive letter and a root. Anything else - empty, relative, or rooted
// without a drive - would resolve against the current directory or drive.
const FULL_DRIVE_PATH = /^[A-Za-z]:[\\/]/;

// `process.env` ignores case on Windows, but a copy of it does not, so the
// usual spellings are tried in turn.
function read(
  environment: WindowsEnvironment,
  names: readonly string[],
): string | undefined {
  for (const name of names) {
    const value = environment[name];
    if (value !== undefined && value !== "") return value;
  }
  return undefined;
}

function windowsRoot(environment: WindowsEnvironment): string {
  const root = read(environment, [
    "SystemRoot",
    "SYSTEMROOT",
    "windir",
    "WINDIR",
  ]);
  return root !== undefined && FULL_DRIVE_PATH.test(root)
    ? root
    : DEFAULT_WINDOWS_ROOT;
}

/** Full path of a program that ships with Windows, under `System32`. */
export function windowsSystemProgram(
  relativePath: string,
  environment: WindowsEnvironment = process.env,
): string {
  const system = win32.join(windowsRoot(environment), "System32");
  const program = win32.join(system, relativePath);
  if (
    win32.isAbsolute(relativePath) ||
    !program.toLowerCase().startsWith(`${system.toLowerCase()}\\`)
  )
    throw new Error("program path must stay inside the Windows directory");
  return program;
}

/** Windows PowerShell 5.1, the only PowerShell this CLI starts. */
export function powerShellExecutable(
  environment: WindowsEnvironment = process.env,
): string {
  return windowsSystemProgram(
    "WindowsPowerShell\\v1.0\\powershell.exe",
    environment,
  );
}

/** Whether a path names an existing file. A missing path is `false`. */
export function isExistingFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * Finds a program the user installed, the way Windows would, minus the current
 * directory: only PATH entries that are full paths are searched, in order.
 */
export function findOnWindowsPath(
  fileName: string,
  environment: WindowsEnvironment = process.env,
  isFile: (path: string) => boolean = isExistingFile,
): string | undefined {
  if (win32.basename(fileName) !== fileName || fileName === "")
    throw new Error("program name must not contain a directory");
  const path = read(environment, ["Path", "PATH", "path"]);
  if (path === undefined) return undefined;
  for (const entry of path.split(";")) {
    // PATH entries may be quoted; the quotes are not part of the directory.
    const directory = entry.trim().replace(/^"(.*)"$/, "$1");
    if (!FULL_DRIVE_PATH.test(directory) && !directory.startsWith("\\\\"))
      continue;
    const candidate = win32.join(directory, fileName);
    if (isFile(candidate)) return candidate;
  }
  return undefined;
}
