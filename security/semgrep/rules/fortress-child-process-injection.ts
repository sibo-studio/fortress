import { exec, execFile, spawn } from "node:child_process";
declare const branch: string;

// ruleid: fortress-child-process-injection
exec(`git checkout ${branch}`);

// ruleid: fortress-child-process-injection
spawn("git", ["log"], { shell: true });

// ok: fortress-child-process-injection
execFile("git", ["checkout", branch]);
