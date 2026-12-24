#!/usr/bin/env node
/**
 * Real install-path check against the locally installed DSH (0.3.0-rc.5):
 * packs this package, installs the tarball into an isolated profile via
 * `dsh plugin add`, confirms automatic bundle activation without editing the
 * profile's cordis.patch.yml, and boots the default-configured plugin from a
 * cwd that is an ancestor of DSH_HOME (as DSH Desktop does from the user home)
 * with a driver loaded through a separate --patch overlay.
 */

import { spawn, spawnSync } from 'node:child_process'
import { cp, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parsePackJson, runNpmSync } from './npm-cli.mjs'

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

function runDsh(dshCli, args, env, cwd) {
  const launch = dshLaunch(dshCli)
  const result = spawnSync(launch.command, [...launch.argsPrefix, ...args], {
    cwd,
    env: { ...env, ...launch.env },
    encoding: 'utf8',
    windowsHide: true,
  })
  if (result.error) throw result.error
  if (result.status !== 0) {
    throw new Error(
      `dsh ${args.join(' ')} exited with code ${String(result.status)}\nstdout:\n${result.stdout ?? ''}\nstderr:\n${result.stderr ?? ''}`,
    )
  }
  return result.stdout ?? ''
}

function runNpm(args, cwd) {
  const result = runNpmSync(args, cwd)
  if (result.error) throw result.error
  if (result.status !== 0) {
    throw new Error(`npm ${args.join(' ')} exited with code ${String(result.status)}\n${(result.stderr ?? result.stdout ?? '').trim()}`)
  }
  return result.stdout ?? ''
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
      try {
        const parsed = JSON.parse(await readFile(reportPath, 'utf8'))
        await new Promise(resolve => setTimeout(resolve, 150))
        return parsed
      } catch {
        // The writer may still be replacing the report; retry until timeout.
      }
    }
    if (child.exitCode !== null) {
      throw new Error(`DSH exited early with code ${String(child.exitCode)}`)
    }
    await new Promise(resolve => setTimeout(resolve, 150))
  }
  throw new Error(`timed out after ${String(timeoutMs)}ms waiting for ${reportPath}`)
}

async function runLivePhase(dshCli, args, env, cwd, reportPath, timeoutMs) {
  await rm(reportPath, { force: true })
  const launch = dshLaunch(dshCli)
  const child = spawn(launch.command, [...launch.argsPrefix, ...args], {
    cwd,
    env: { ...env, ...launch.env },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8')
  child.stderr?.setEncoding('utf8')
  child.stdout?.on('data', (chunk) => { stdout += chunk })
  child.stderr?.on('data', (chunk) => { stderr += chunk })
  try {
    const report = await waitForReport(reportPath, child, timeoutMs)
    return { report, stdout, stderr }
  } catch (error) {
    const detail = new Error(error instanceof Error ? error.message : String(error))
    detail.stdout = stdout
    detail.stderr = stderr
    throw detail
  } finally {
    killTree(child)
    await new Promise(resolve => setTimeout(resolve, 350))
  }
}

/**
 * Run the real bundle-install check.
 * @returns {Promise<{ ok: boolean, checks: Array<object>, fatal: string | null, root: string | null, stdout: string, stderr: string }>}
 */
export async function verifyInstall(options = {}) {
  const dshCli = process.env.DSH_CLI ?? defaultDsh
  const checks = []
  let root = null
  let fatal = null
  let stdout = ''
  let stderr = ''
  const keepTemp = options.keepTemp === true
  try {
    if (!(await exists(dshCli))) throw new Error(`DSH CLI not found at ${dshCli}; set DSH_CLI to the local dsh.cmd path`)
    if (!(await exists(path.join(projectRoot, 'lib', 'index.js')))) {
      throw new Error('lib/ is missing; run `npm run build` before `npm run verify:install`')
    }

    root = await mkdtemp(path.join(os.tmpdir(), 'dsh-install-verify-'))
    const home = path.join(root, 'home')
    const workspace = path.join(root, 'workspace')
    const profileDir = path.join(home, 'profiles', 'installtest')
    const driverDir = path.join(root, 'install-driver')
    const reportPath = path.join(root, 'report.json')
    const packDir = path.join(root, 'pack')
    await mkdir(home, { recursive: true })
    await mkdir(workspace, { recursive: true })
    await mkdir(driverDir, { recursive: true })
    await mkdir(packDir, { recursive: true })

    const packedRaw = runNpm(['pack', '--json', '--ignore-scripts', '--pack-destination', packDir], projectRoot)
    const packed = parsePackJson(packedRaw)
    const entry = Array.isArray(packed) ? packed[0] : packed
    const tarball = path.join(packDir, entry.filename)
    if (!(await exists(tarball))) throw new Error(`npm pack did not create ${tarball}`)
    checks.push({ name: 'npm pack creates installable tarball', ok: true, detail: entry.filename })

    const env = { ...process.env, DSH_HOME: home }
    runDsh(dshCli, ['--profile', 'installtest', '--from-default-profile', 'web', '--dump-config'], env, workspace)
    const initialManifest = JSON.parse(await readFile(path.join(profileDir, 'package.json'), 'utf8'))
    if (!Array.isArray(initialManifest.dsh?.profile?.bundles) || !initialManifest.dsh.profile.bundles.includes('@deepseek-ai/dsh-web-app')) {
      throw new Error('fresh web profile did not include @deepseek-ai/dsh-web-app')
    }
    const initialPatch = await readFile(path.join(profileDir, 'cordis.patch.yml'), 'utf8')
    checks.push({ name: 'isolated web profile initialized with default bundles only', ok: true })

    runDsh(dshCli, ['plugin', '--profile', 'installtest', 'add', tarball], env, workspace)
    const installedManifest = JSON.parse(await readFile(path.join(profileDir, 'package.json'), 'utf8'))
    if (installedManifest.dependencies?.['dsh-access-grants'] === undefined) {
      throw new Error('dsh plugin add did not add dsh-access-grants dependency')
    }
    if (!Array.isArray(installedManifest.dsh?.profile?.bundles) || !installedManifest.dsh.profile.bundles.includes('dsh-access-grants')) {
      throw new Error('dsh plugin add did not add dsh-access-grants to dsh.profile.bundles')
    }
    const installedPatch = await readFile(path.join(profileDir, 'cordis.patch.yml'), 'utf8')
    if (installedPatch !== initialPatch) {
      throw new Error('profile cordis.patch.yml changed during bundle install; manual plugin row must not be required')
    }
    checks.push({ name: 'dsh plugin add activates the bundle without editing profile cordis.patch.yml', ok: true })

    const dumpConfig = runDsh(dshCli, ['--profile', 'installtest', '--dump-config'], env, workspace)
    if (!dumpConfig.includes('# == dsh-access-grants') || !/id:\s*access-grants\b/.test(dumpConfig) || !/name:\s*dsh-access-grants\b/.test(dumpConfig)) {
      throw new Error('composed config does not contain the inserted access-grants row')
    }
    const layerBlock = dumpConfig.split('# == dsh-access-grants')[1]?.split('# ==')[0] ?? ''
    if (/^\s+config:\s*$/m.test(layerBlock)) {
      throw new Error('access-grants row unexpectedly carries manual config in composed config')
    }
    checks.push({ name: 'composed config inserts id access-grants / name dsh-access-grants without manual config', ok: true })

    await writeFile(path.join(driverDir, 'package.json'), `${JSON.stringify({
      name: 'install-driver',
      private: true,
      type: 'module',
      main: 'index.mjs',
      exports: { '.': './index.mjs' },
    }, null, 2)}\n`, 'utf8')
    await cp(path.join(projectRoot, 'test', 'fixtures', 'install-driver.mjs'), path.join(driverDir, 'index.mjs'))
    const driverUrl = pathToFileURL(path.join(driverDir, 'index.mjs')).href
    const driverPatchPath = path.join(root, 'driver.patch.yml')
    await writeFile(driverPatchPath, [
      '- insert:',
      '    - id: install-driver',
      `      name: ${JSON.stringify(driverUrl)}`,
      '',
    ].join('\n'), 'utf8')

    const live = await runLivePhase(
      dshCli,
      ['--profile', 'installtest', '--patch', driverPatchPath, '--no-open', '--port', '0'],
      {
        ...env,
        INSTALL_DRIVER_REPORT: reportPath,
        INSTALL_DRIVER_WORKSPACE: workspace,
        INSTALL_DRIVER_HOME: home,
      },
      root,
      reportPath,
      options.timeoutMs ?? 30000,
    )
    stdout = live.stdout
    stderr = live.stderr
    if (live.report.ok !== true) fatal = live.report.fatal ?? 'install driver failed'
    for (const check of live.report.checks ?? []) {
      checks.push({ name: `install: ${check.name}`, ok: check.ok === true, error: check.error, detail: check.detail })
    }
    if ((live.report.checks ?? []).length === 0) {
      checks.push({ name: 'install: driver produced checks', ok: false, error: 'no checks reported' })
    }
  } catch (error) {
    fatal = error instanceof Error ? (error.stack ?? error.message) : String(error)
    if (error && typeof error === 'object') {
      if (typeof error.stdout === 'string') stdout = error.stdout
      if (typeof error.stderr === 'string') stderr = error.stderr
    }
  } finally {
    if (root !== null && !keepTemp) {
      await rm(root, { recursive: true, force: true }).catch(() => undefined)
    }
  }
  return {
    ok: fatal === null && checks.length > 0 && checks.every(check => check.ok),
    checks,
    fatal,
    root: keepTemp ? root : null,
    stdout,
    stderr,
  }
}

if (isMain()) {
  try {
    const result = await verifyInstall({ keepTemp: process.argv.includes('--keep-temp') })
    for (const check of result.checks) {
      console.log(`${check.ok ? 'PASS' : 'FAIL'} ${check.name}`)
      if (!check.ok && check.error) console.log(`  ${check.error}`)
    }
    if (result.fatal) console.log(`FATAL ${result.fatal}`)
    if (result.root) console.log(`kept temp root: ${result.root}`)
    if (result.stderr.trim() !== '') console.log(`--- DSH stderr ---\n${result.stderr}`)
    console.log(`verify:install ${result.ok ? 'OK' : 'FAILED'}`)
    process.exitCode = result.ok ? 0 : 1
  } catch (error) {
    console.error(`verify:install failed: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`)
    process.exitCode = 1
  }
}
