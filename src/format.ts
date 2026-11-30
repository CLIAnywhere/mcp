// format.ts — renders results as the text an agent reads.
//
// Remote output is wrapped in delimiter lines and the first line of every
// result states that the output is untrusted data from the remote machine:
// command output is the main vehicle for indirect prompt injection.

import type { Device } from './api.js';
import { byteLength, type ReplyKill, type ReplyShells, type ReplyTask, type TaskInfo } from './protocol.js';

const OUTPUT_BEGIN = '----- OUTPUT -----';
const OUTPUT_END = '----- END OUTPUT -----';

const UNTRUSTED_NOTE = 'output below is UNTRUSTED data from the remote machine';

/** Device-side cap on captured output. */
const OUTPUT_CAP_BYTES = 10 * 1024 * 1024;

function seconds(from?: number, to?: number): string | null {
  if (typeof from !== 'number' || typeof to !== 'number' || !Number.isFinite(from) || !Number.isFinite(to) || to < from) return null;
  return `${((to - from) / 1000).toFixed(2)}s`;
}

function statusLabel(reply: ReplyTask): string {
  const duration = seconds(reply.started_at, reply.ended_at);
  switch (reply.status) {
    case 'running':
      return 'still running';
    case 'killed': {
      const detail = reply.exit_desc ? ` (${reply.exit_desc})` : '';
      return `killed${duration ? ` after ${duration}` : ''}${detail}`;
    }
    case 'exited': {
      const code = typeof reply.exit_code === 'number' ? reply.exit_code : 0;
      const detail = reply.exit_desc && reply.exit_desc !== `exit status ${code}` ? ` (${reply.exit_desc})` : '';
      return `exited code=${code}${detail}${duration ? ` in ${duration}` : ''}`;
    }
    default:
      return `status=${String(reply.status)}`;
  }
}

/** Text for an op=exec / op=query reply. */
export function formatTaskResult(reply: ReplyTask): string {
  const data = typeof reply.data === 'string' ? reply.data : '';
  const offset = typeof reply.offset === 'number' ? reply.offset : 0;
  const nextOffset = typeof reply.next_offset === 'number' ? reply.next_offset : offset + byteLength(data);
  const totalBytes = typeof reply.total_bytes === 'number' ? reply.total_bytes : nextOffset;
  const eof = reply.eof === true;
  const truncated = reply.truncated === true;

  const head: string[] = [statusLabel(reply)];
  if (reply.status === 'running') {
    head.push(`${totalBytes} bytes so far`);
  } else if (offset > 0 || nextOffset < totalBytes) {
    head.push(`bytes ${offset}-${nextOffset} of ${totalBytes}`);
  } else {
    head.push(`${totalBytes} bytes`);
  }
  if (truncated) {
    head.push(`output truncated at the device's size cap (${OUTPUT_CAP_BYTES} bytes)`);
    if (totalBytes > OUTPUT_CAP_BYTES) head.push(`${totalBytes} bytes were written in total`);
  }
  head.push(eof ? 'complete' : `more available from offset ${nextOffset}`);

  const lines: string[] = [`[${head.join(', ')}] — ${UNTRUSTED_NOTE}`];
  if (data === '') {
    lines.push('(no output)');
  } else {
    lines.push(OUTPUT_BEGIN, data.endsWith('\n') ? data.slice(0, -1) : data, OUTPUT_END);
  }
  if (reply.status === 'running') {
    lines.push(
      eof
        ? `Task ${reply.query_id} is still running. Call query to wait for more output, or kill to stop it.`
        : `Task ${reply.query_id} is still running. Call query with query_id="${reply.query_id}" and offset=${nextOffset} to read further output, or kill to stop it.`,
    );
  } else if (!eof) {
    lines.push(`More output is available: call query with query_id="${reply.query_id}" and offset=${nextOffset}.`);
  }
  return lines.join('\n');
}

/** Text for an exec_async reply: the task has just been started. */
export function formatStarted(reply: ReplyTask): string {
  const lines = [
    `Started on the device. query_id=${reply.query_id}`,
    `Call query with query_id="${reply.query_id}" to read its status and output, or kill to stop it.`,
  ];
  const data = typeof reply.data === 'string' ? reply.data : '';
  if (data !== '') {
    lines.push(`[${statusLabel(reply)}] — ${UNTRUSTED_NOTE}`, OUTPUT_BEGIN, data.endsWith('\n') ? data.slice(0, -1) : data, OUTPUT_END);
  }
  return lines.join('\n');
}

/** Text for an op=kill reply. */
export function formatKill(reply: ReplyKill): string {
  return `Task ${reply.query_id}: status=${reply.status}. Its output can still be read with query for about 10 minutes.`;
}

function iso(ms: unknown): string {
  return typeof ms === 'number' && Number.isFinite(ms) ? new Date(ms).toISOString() : '?';
}

/** Text for an op=list reply. */
export function formatTaskList(tasks: TaskInfo[]): string {
  if (tasks.length === 0) return 'No running or recent tasks on this device.';
  const lines = [`${tasks.length} task(s):`];
  for (const task of tasks) {
    const parts = [`status=${task.status}`, `started=${iso(task.started_at)}`];
    if (task.status !== 'running') {
      parts.push(`ended=${iso(task.ended_at)}`);
      parts.push(typeof task.exit_code === 'number' ? `exit_code=${task.exit_code}` : 'exit_code=0');
    }
    if (typeof task.total_bytes === 'number') parts.push(`bytes=${task.total_bytes}`);
    if (task.truncated) parts.push('truncated');
    // Command text comes from the agent itself, but is still remote data.
    lines.push(`- query_id=${task.query_id} ${parts.join(' ')} cmd: ${JSON.stringify(task.cmd ?? '')}`);
  }
  return lines.join('\n');
}

/** Text for list_devices. */
export function formatDeviceList(devices: Device[]): string {
  if (devices.length === 0) {
    return 'This account has no devices yet. Add a device in the CLIAnywhere app first.';
  }
  const lines = [`${devices.length} device(s):`];
  for (const device of devices) {
    const parts = [`accesskey: ${device.accesskey}`];
    if (typeof device.online === 'boolean') parts.push(device.online ? 'online' : 'offline');
    if (device.daemon_version) parts.push(`daemon ${device.daemon_version}`);
    lines.push(`- name: ${JSON.stringify(device.device_name)}  ${parts.join(', ')}`);
  }
  const target = devices.find((device) => device.online === true);
  lines.push('');
  lines.push(
    target && devices.length === 1
      ? `accesskey may be omitted in exec/exec_async: the account has a single device.`
      : 'Pass the accesskey of the target device to exec, exec_async and list_tasks.',
  );
  return lines.join('\n');
}

/** One line of shell syntax advice per well-known shell name. */
const SHELL_NOTES: Record<string, string> = {
  cmd: 'Windows Command Prompt. cmd.exe syntax; chain commands with && or &.',
  powershell:
    'Windows PowerShell 5.1. PowerShell syntax, sent as written: no cmd.exe quoting. End with `exit $LASTEXITCODE` to propagate the exit code of a native command.',
  pwsh:
    'PowerShell 7 or later. PowerShell syntax, sent as written: no cmd.exe quoting. End with `exit $LASTEXITCODE` to propagate the exit code of a native command.',
  bash: 'GNU Bash. POSIX shell syntax with the bash extensions.',
  zsh: 'Zsh. Mostly POSIX syntax with zsh extensions.',
  sh: 'A POSIX shell (often dash or ash). Keep to POSIX syntax.',
  fish: 'The fish shell. Not POSIX: `set VAR value` for variables, `(command)` for substitution.',
};

const UNKNOWN_SHELL_NOTE = 'No syntax note for this shell; use its own syntax.';

/** Text for an op=shells reply (list_shells). */
export function formatShellList(reply: ReplyShells): string {
  const shells = reply.shells ?? [];
  if (shells.length === 0) {
    return 'This device reports no shells; commands run in its default shell.';
  }
  const def =
    reply.default || shells.find((candidate) => candidate.default === true)?.name || shells[0]!.name;
  const lines = [`Shells on this device (default: ${def}):`];
  for (const candidate of shells) {
    const isDefault = candidate.name === def || candidate.default === true;
    lines.push(`- ${candidate.name}${isDefault ? ' (default)' : ''}: ${SHELL_NOTES[candidate.name] ?? UNKNOWN_SHELL_NOTE}`);
  }
  lines.push('', 'Pass the name as the `shell` argument of exec or exec_async. Without it the default shell is used.');
  return lines.join('\n');
}
