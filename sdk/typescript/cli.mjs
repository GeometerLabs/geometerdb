#!/usr/bin/env node
import { spawn } from "node:child_process";
import { binary } from "./local.mjs";

const child = spawn(binary(false), process.argv.slice(2), { stdio: "inherit" });
for (const signal of ["SIGTERM","SIGINT"]) process.on(signal, () => child.kill(signal));
child.on("error", e => { console.error(e.message); process.exitCode = 1; });
child.on("exit", code => { process.exitCode = code ?? 1; });
