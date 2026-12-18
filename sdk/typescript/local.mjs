// Loaded only by GeometerDB.local() and the CLI shim, never by the browser client.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

export function binary(allowPath = true) {
  if (process.env.GEOMETERDB_BIN) return process.env.GEOMETERDB_BIN;
  try {
    return createRequire(import.meta.url).resolve(
      `@geometer/geometerdb-cli-${process.platform}-${process.arch}/geometerdb`,
    );
  } catch (err) {
    if (allowPath) return "geometerdb";
    throw new Error("Missing native GeometerDB CLI. Install optional dependencies or set GEOMETERDB_BIN.", { cause: err });
  }
}

export async function start(path, command = binary()) {
  const token = randomBytes(32).toString("hex");
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GEOMETERDB_")));
  env.GEOMETERDB_TOKEN = token;
  const directory = path == null ? mkdtempSync(join(tmpdir(), "geometerdb-")) : null;
  const cleanup = () => {
    if (directory) rmSync(directory, { recursive: true, force: true });
  };
  let child;
  try {
    child = spawn(command, ["serve", "--db", path ?? join(directory, "local.db"), "--port", "0"],
                  { env, stdio: ["ignore", "pipe", "inherit"] });
  } catch (e) {
    cleanup();
    throw e;
  }
  const stop = () => { child.kill(); };
  process.once("exit", stop);
  const closed = new Promise(resolve => child.once("close", () => {
    process.off("exit", stop);
    cleanup();
    resolve();
  }));
  const close = async () => {
    if (child.exitCode === null && !child.killed) stop();
    await closed;
  };
  let timer;
  try {
    const url = await new Promise((resolve, reject) => {
      let output = "";
      timer = setTimeout(() => reject(new Error("GeometerDB startup timed out")), 15000);
      child.once("error", reject);
      child.once("exit", () => reject(new Error("GeometerDB stopped during startup")));
      child.stdout.on("data", chunk => {
        output = (output + chunk).slice(-4096);
        const match = /HTTP API:\s+(http:\/\/127\.0\.0\.1:\d+)\/v1\/health/.exec(output);
        if (match) resolve(match[1]);
      });
    });
    return { url, token, close };
  } catch (e) {
    await close();
    throw e;
  } finally {
    clearTimeout(timer);
  }
}
