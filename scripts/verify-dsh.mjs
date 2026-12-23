#!/usr/bin/env node
/**
 * Stage 0 real-composition check against the locally installed DSH 0.3.0-rc.4.
 *
 * Prepares an isolated DSH_HOME with a temporary web profile that loads this
 * package plus a test driver, boots the real DSH web process, waits for the
 * driver's JSON report, and cleans up the process and temporary directory.
 */

import { spawn, spawnSync } from 'node:child_process'
import { cp, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const projectRoot = path.resolve(import.meta.dirname, '..')
const defaultDsh = 'C:/Users/user/AppData/Local/Programs/DeepSeek Harness/resources/runtime/cli/bin/dsh.cmd'

function isMain() {
  if (!process.argv[1]) return false
  const entry = path.resolve(process.argv[1])
  const self = fileURLToPath(import.meta.url)
  return process.platform === 'win32'
    ? entry.toLowerCase() === self.toLowerCase()
    : entry === self
}

async function exists(target) {
  try {
    await stat(target)
    return true
  } catch {
    return false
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

async function prepareHarness() {
  const dshCli = process.env.DSH_CLI ?? defaultDsh
  if (!(await exists(dshCli))) {
    throw new Error(`DSH CLI not found at ${dshCli}; set DSH_CLI to the local dsh.cmd path`)
  }
  if (!(await exists(path.join(projectRoot, 'lib', 'index.js')))) {
    throw new Error('lib/ is missing; run `npm run build` before `npm run verify:dsh`')
  }

  const root = await mkdtemp(path.join(os.tmpdir(), 'dsh-stage0-'))
  const home = path.join(root, 'home')
  const workspace = path.join(root, 'workspace')
  const profileDir = path.join(home, 'profiles', 'stage0')
  const driverDir = path.join(root, 'stage0-driver')
  const reportPath = path.join(root, 'report.json')

  await mkdir(path.join(profileDir, 'node_modules'), { recursive: true })
  await mkdir(workspace, { recursive: true })
  await mkdir(driverDir, { recursive: true })

  await linkOrCopyPackage(projectRoot, path.join(profileDir, 'node_modules', 'dsh-access-grants'))

  await writeFile(path.join(profileDir, 'package.json'), `${JSON.stringify({
    name: 'dsh-profile-stage0',
    private: true,
    dependencies: { 'dsh-access-grants': `file:${projectRoot.replaceAll('\\', '/')}` },
    dsh: {
      profile: {
        bundles: ['@deepseek-ai/dsh-base', '@deepseek-ai/dsh-web-app'],
      },
    },
  }, null, 2)}\n`, 'utf8')
  await writeFile(path.join(profileDir, 'pnpm-workspace.yaml'), 'packages:\n  - .\nnodeLinker: hoisted\nautoInstallPeers: false\n', 'utf8')
  await writeFile(path.join(profileDir, 'cordis.yml'), '[]\n', 'utf8')

  await writeFile(path.join(driverDir, 'package.json'), `${JSON.stringify({
    name: 'stage0-driver',
    private: true,
    type: 'module',
    main: 'index.mjs',
    exports: { '.': './index.mjs' },
  }, null, 2)}\n`, 'utf8')
  await cp(path.join(projectRoot, 'test', 'fixtures', 'stage0-driver.mjs'), path.join(driverDir, 'index.mjs'))
  const driverUrl = pathToFileURL(path.join(driverDir, 'index.mjs')).href

  await writeFile(path.join(profileDir, 'cordis.patch.yml'), [
    '- insert:',
    '    - id: access-grants',
    '      name: dsh-access-grants',
    '    - id: stage0-driver',
    `      name: ${JSON.stringify(driverUrl)}`,
    '',
  ].join('\n'), 'utf8')

  return { dshCli, root, home, workspace, profileDir, reportPath }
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

function spawnDsh(dshCli, args, env) {
  const launch = dshLaunch(dshCli)
  return spawn(launch.command, [...launch.argsPrefix, ...args], {
    env: { ...env, ...launch.env },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
}

function killTree(child) {
  if (child === undefined || child.exitCode !== null) return
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true })
  } else {
    child.kill('SIGKILL')
  }
}

async function waitForReport(reportPath, child, timeoutMs) {
  const started = Date.now()
  while (Date.now() - started < timeoutMs) {
    if (await exists(reportPath)) {
      await new Promise(resolve => setTimeout(resolve, 100))
      return JSON.parse(await readFile(reportPath, 'utf8'))
    }
    if (child.exitCode !== null) {
      throw new Error(`DSH exited early with code ${String(child.exitCode)}`)
    }
    await new Promise(resolve => setTimeout(resolve, 150))
  }
  throw new Error(`timed out after ${String(timeoutMs)}ms waiting for ${reportPath}`)
}

/**
 * Run the Stage 0 real DSH composition check.
 * @returns {Promise<{ ok: boolean, report: object, stdout: string, stderr: string, root: string }>}
 */
export async function verifyDsh(options = {}) {
  const harness = await prepareHarness()
  const env = {
    ...process.env,
    DSH_HOME: harness.home,
    STAGE0_REPORT: harness.reportPath,
    STAGE0_WORKSPACE: harness.workspace,
  }
  // Avoid resolving a user profile or interactive browser handoff.
  env.DSH_HOME = harness.home

  const child = spawnDsh(harness.dshCli, ['--profile', 'stage0', '--no-open', '--port', '0'], env)
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8')
  child.stderr?.setEncoding('utf8')
  child.stdout?.on('data', (chunk) => { stdout += chunk })
  child.stderr?.on('data', (chunk) => { stderr += chunk })

  try {
    const report = await waitForReport(harness.reportPath, child, options.timeoutMs ?? 30000)
    return { ok: report.ok === true, report, stdout, stderr, root: harness.root }
  } catch (error) {
    const detail = new Error(error instanceof Error ? error.message : String(error))
    detail.stdout = stdout
    detail.stderr = stderr
    detail.root = harness.root
    throw detail
  } finally {
    killTree(child)
    await new Promise(resolve => setTimeout(resolve, 300))
    if (!options.keepTemp) await rm(harness.root, { recursive: true, force: true })
  }
}

if (isMain()) {
  try {
    const result = await verifyDsh({ keepTemp: process.argv.includes('--keep-temp') })
    for (const check of result.report.checks ?? []) {
      console.log(`${check.ok ? 'PASS' : 'FAIL'} ${check.name}`)
      if (!check.ok) console.log(`  ${check.error}`)
    }
    if (result.report.fatal) console.log(`FATAL ${result.report.fatal}`)
    if (result.stderr.trim() !== '') console.log(`--- DSH stderr ---\n${result.stderr}`)
    console.log(`verify:dsh ${result.ok ? 'OK' : 'FAILED'}`)
    process.exitCode = result.ok ? 0 : 1
  } catch (error) {
    console.error(`verify:dsh failed: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`)
    if (error && typeof error === 'object' && 'stdout' in error) {
      console.error(`--- DSH stdout ---\n${String(error.stdout ?? '')}`)
      console.error(`--- DSH stderr ---\n${String(error.stderr ?? '')}`)
    }
    process.exitCode = 1
  }
}
