#!/usr/bin/env node
/**
 * Stage 3 manual browser-e2e harness for local DSH 0.3.0-rc.5.
 *
 * Prepares an isolated DSH_HOME/profile with this package and test/fixtures/
 * ui-driver.mjs, starts the real DSH web server, and writes current.json with
 * its authenticated URL, command/report paths and policy/workspace locations.
 * Intended for driving the Web UI with the manual/browser verification steps;
 * Stage 2 headless composition stays covered by `npm run verify:dsh`.
 */

import { spawn, spawnSync } from 'node:child_process'
import { cp, mkdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const projectRoot = path.resolve(import.meta.dirname, '..')
const defaultDsh = 'C:/Users/user/AppData/Local/Programs/DeepSeek Harness/resources/runtime/cli/bin/dsh.cmd'

async function exists(target) {
  try {
    await stat(target)
    return true
  } catch {
    return false
  }
}

function validPolicy() {
  return {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      { id: 'allow-read', match: { tools: ['ag_read'], paths: ['src/**'] }, action: 'allow' },
      { id: 'deny-secrets', match: { paths: ['**/.env'] }, action: 'deny' },
      {
        id: 'ask-edit',
        match: { tools: ['ag_edit'], paths: ['src/**'] },
        action: 'ask',
        grant: {
          ttl: ['15m', 'session'],
          maxTtl: '1h',
          maxUses: 10,
          subagents: true,
          scopes: ['call', 'rule'],
        },
      },
      {
        id: 'ask-exec',
        match: { tools: ['ag_exec'] },
        action: 'ask',
        grant: { ttl: ['15m'], maxUses: 1, subagents: false, agents: ['main'] },
      },
      { id: 'echo-allow', match: { tools: ['ag_echo'] }, action: 'allow' },
    ],
    sessionProfiles: [
      {
        id: 'strict',
        title: { en: 'Strict', ru: 'Строгий' },
        rules: [{ ruleId: 'allow-read', action: 'ask' }],
      },
    ],
  }
}

async function linkOrCopyPackage(source, destination) {
  await mkdir(path.dirname(destination), { recursive: true })
  try {
    await symlink(source, destination, process.platform === 'win32' ? 'junction' : 'dir')
  } catch {
    await mkdir(destination, { recursive: true })
    for (const entry of ['package.json', 'lib', 'locale', 'docs', 'README.md']) {
      const from = path.join(source, entry)
      if (await exists(from)) await cp(from, path.join(destination, entry), { recursive: true })
    }
  }
}

function dshLaunch(dshCli) {
  if (process.platform === 'win32' && dshCli.toLowerCase().endsWith('.cmd')) {
    const binDir = path.dirname(dshCli)
    const resourcesDir = path.resolve(binDir, '..', '..', '..')
    const appRoot = path.resolve(resourcesDir, '..')
    return {
      command: path.join(appRoot, 'DeepSeek Harness.exe'),
      argsPrefix: [
        '--expose-internals',
        path.join(resourcesDir, 'app.asar', 'dsh', 'node_modules', '@deepseek-ai', 'dsh-desktop-host', 'lib', 'cli.js'),
      ],
      env: { ELECTRON_RUN_AS_NODE: '1' },
    }
  }
  return { command: dshCli, argsPrefix: [], env: {} }
}

function killTree(child) {
  if (child === undefined || child.exitCode !== null) return
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true })
  } else {
    child.kill('SIGKILL')
  }
}

async function main() {
  const dshCli = process.env.DSH_CLI ?? defaultDsh
  if (!(await exists(dshCli))) {
    throw new Error(`DSH CLI not found at ${dshCli}; set DSH_CLI to the local dsh.cmd path`)
  }
  if (!(await exists(path.join(projectRoot, 'lib', 'index.js')))) {
    throw new Error('lib/ is missing; run `npm run build` before the UI harness')
  }

  const root = path.resolve(process.env.UI_HARNESS_ROOT ?? path.join(os.tmpdir(), 'dsh-ui-e2e'))
  await rm(root, { recursive: true, force: true })
  const home = path.join(root, 'home')
  const workspace = path.join(root, 'workspace')
  const policyDir = path.join(root, 'policy')
  const dataDir = path.join(root, 'data')
  const profileDir = path.join(home, 'profiles', 'ui')
  const driverDir = path.join(root, 'ui-driver')
  const commandPath = path.join(root, 'command.json')
  const reportPath = path.join(root, 'report.json')
  const currentPath = path.join(root, 'current.json')
  const stdoutPath = path.join(root, 'stdout.log')
  const stderrPath = path.join(root, 'stderr.log')
  const policyPath = path.join(policyDir, 'policy.json')

  await mkdir(path.join(profileDir, 'node_modules'), { recursive: true })
  await mkdir(path.join(workspace, 'src'), { recursive: true })
  await mkdir(policyDir, { recursive: true })
  await mkdir(driverDir, { recursive: true })
  await writeFile(path.join(workspace, 'src', 'app.ts'), 'export const value = 1;\n', 'utf8')
  await writeFile(path.join(workspace, '.env'), 'SECRET=1\n', 'utf8')
  await writeFile(policyPath, `${JSON.stringify(validPolicy(), null, 2)}\n`, 'utf8')

  await linkOrCopyPackage(projectRoot, path.join(profileDir, 'node_modules', 'dsh-access-grants'))
  await writeFile(path.join(profileDir, 'package.json'), `${JSON.stringify({
    name: 'dsh-profile-ui',
    private: true,
    dependencies: { 'dsh-access-grants': `file:${projectRoot.replaceAll('\\', '/')}` },
    dsh: { profile: { bundles: ['@deepseek-ai/dsh-base', '@deepseek-ai/dsh-web-app'] } },
  }, null, 2)}\n`, 'utf8')
  await writeFile(path.join(profileDir, 'pnpm-workspace.yaml'), 'packages:\n  - .\nnodeLinker: hoisted\nautoInstallPeers: false\n', 'utf8')
  await writeFile(path.join(profileDir, 'cordis.yml'), '[]\n', 'utf8')

  await writeFile(path.join(driverDir, 'package.json'), `${JSON.stringify({
    name: 'ui-driver',
    private: true,
    type: 'module',
    main: 'index.mjs',
    exports: { '.': './index.mjs' },
  }, null, 2)}\n`, 'utf8')
  await cp(path.join(projectRoot, 'test', 'fixtures', 'ui-driver.mjs'), path.join(driverDir, 'index.mjs'))
  const driverUrl = pathToFileURL(path.join(driverDir, 'index.mjs')).href

  await writeFile(path.join(profileDir, 'cordis.patch.yml'), [
    '- insert:',
    '    - id: access-grants',
    '      name: dsh-access-grants',
    '      config:',
    `        tenantId: ${JSON.stringify('acme')}`,
    `        policyPath: ${JSON.stringify(policyPath)}`,
    `        dataDir: ${JSON.stringify(dataDir)}`,
    `        locale: ${JSON.stringify('en')}`,
    '        autoReloadPolicy: false',
    '        allowPolicyEdit: true',
    '        askGraceMs: 500',
    '        expirySweepIntervalMs: 60000',
    '        workspaceRoots:',
    `          - ${JSON.stringify(workspace)}`,
    '    - id: ui-driver',
    `      name: ${JSON.stringify(driverUrl)}`,
    '',
  ].join('\n'), 'utf8')

  const launch = dshLaunch(dshCli)
  const env = {
    ...process.env,
    DSH_HOME: home,
    UI_DRIVER_COMMAND: commandPath,
    UI_DRIVER_REPORT: reportPath,
    UI_DRIVER_WORKSPACE: workspace,
    ...launch.env,
  }
  const child = spawn(launch.command, [...launch.argsPrefix, '--profile', 'ui', '--no-open', '--port', '0'], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8')
  child.stderr?.setEncoding('utf8')
  child.stdout?.on('data', (chunk) => { stdout += chunk; void writeFile(stdoutPath, stdout, 'utf8').catch(() => undefined) })
  child.stderr?.on('data', (chunk) => { stderr += chunk; void writeFile(stderrPath, stderr, 'utf8').catch(() => undefined) })

  let url = null
  const started = Date.now()
  while (Date.now() - started < 30000) {
    const match = /dsh web:\s*(https?:\/\/\S+)/.exec(stdout)
    if (match?.[1]) {
      url = match[1]
      break
    }
    if (child.exitCode !== null) {
      throw new Error(`DSH exited early (${String(child.exitCode)})\nstdout:\n${stdout}\nstderr:\n${stderr}`)
    }
    await new Promise(resolve => setTimeout(resolve, 150))
  }
  if (url === null) {
    killTree(child)
    throw new Error(`timed out waiting for DSH web URL\nstdout:\n${stdout}\nstderr:\n${stderr}`)
  }

  const current = {
    root, home, workspace, policyDir, dataDir, policyPath, profileDir,
    commandPath, reportPath, stdoutPath, stderrPath, url,
    childPid: child.pid ?? null,
    startedAt: Date.now(),
  }
  await writeFile(currentPath, `${JSON.stringify(current, null, 2)}\n`, 'utf8')
  console.log(JSON.stringify(current))

  const stop = () => {
    killTree(child)
    process.exit(0)
  }
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
  child.on('exit', (code) => {
    console.log(`DSH exited with code ${String(code)}`)
    process.exit(0)
  })
}

main().catch((error) => {
  console.error(error instanceof Error ? (error.stack ?? error.message) : String(error))
  process.exitCode = 1
})
