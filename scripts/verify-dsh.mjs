#!/usr/bin/env node
/**
 * Stage 2 real-composition check against the locally installed DSH 0.3.0-rc.5.
 *
 * Runs isolated DSH web processes with a temporary profile that loads this
 * package plus a test driver. Scenarios cover the full host contour: allow/
 * deny/ask, approval grants and revocation, TTL/uses, restart/resume, subagent
 * inheritance, session settings, owner-only Remote, headless no-answerer,
 * corrupt policy recovery, rejection of a policy inside the workspace and
 * path resolution through a deterministic workspace directory junction that
 * escapes outside or targets an explicitly denied real path.
 */

import { spawn, spawnSync } from 'node:child_process'
import { realpathSync } from 'node:fs'
import { cp, lstat, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const projectRoot = path.resolve(import.meta.dirname, '..')
const defaultDsh = 'C:/Users/user/AppData/Local/Programs/DeepSeek Harness/resources/runtime/cli/bin/dsh.cmd'
const DIRECTORY_LINK_TYPE = process.platform === 'win32' ? 'junction' : 'dir'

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

function validPolicy(extraRules = []) {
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
          ttl: ['200ms', '15m', 'session'],
          maxTtl: '1h',
          maxUses: 2,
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
      ...extraRules,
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

function toPosixPath(value) {
  return value.replaceAll('\\', '/')
}

async function createDirectoryLinkOrThrow(target, linkPath) {
  try {
    await symlink(target, linkPath, DIRECTORY_LINK_TYPE)
  } catch (error) {
    const detail = error instanceof Error
      ? `${String(error.code ?? 'ERROR')}: ${error.message}`
      : String(error)
    throw new Error(
      `Cannot create deterministic directory ${DIRECTORY_LINK_TYPE} fixture ${linkPath} -> ${target} (${detail}); `
      + 'path-resolution e2e requires an environment that can create directory junctions/symlinks',
    )
  }
  let info
  try {
    info = await lstat(linkPath)
  } catch (error) {
    throw new Error(`Cannot inspect created directory-link fixture ${linkPath}: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (!info.isSymbolicLink()) {
    throw new Error(`Deterministic fixture ${linkPath} was created but is not a symlink/junction`)
  }
}

async function preparePathResolutionFixture(root, workspace) {
  const outside = path.join(root, 'outside')
  const srcDir = path.join(workspace, 'src')
  const linkPath = path.join(srcDir, 'escape-link')
  await mkdir(srcDir, { recursive: true })
  await mkdir(outside, { recursive: true })
  await writeFile(path.join(outside, 'outside.txt'), 'TOP-SECRET-OUTSIDE\n', 'utf8')
  await writeFile(path.join(outside, 'protected.txt'), 'TOP-SECRET-PROTECTED\n', 'utf8')
  await createDirectoryLinkOrThrow(outside, linkPath)
  return toPosixPath(realpathSync.native(outside))
}

async function linkOrCopyPackage(source, destination) {
  await mkdir(path.dirname(destination), { recursive: true })
  try {
    await symlink(source, destination, DIRECTORY_LINK_TYPE)
  } catch {
    await mkdir(destination, { recursive: true })
    for (const entry of ['package.json', 'lib', 'locale', 'docs', 'README.md']) {
      const from = path.join(source, entry)
      if (await exists(from)) await cp(from, path.join(destination, entry), { recursive: true })
    }
  }
}

async function prepareHarness(scenario, options = {}) {
  const dshCli = process.env.DSH_CLI ?? defaultDsh
  if (!(await exists(dshCli))) {
    throw new Error(`DSH CLI not found at ${dshCli}; set DSH_CLI to the local dsh.cmd path`)
  }
  if (!(await exists(path.join(projectRoot, 'lib', 'index.js')))) {
    throw new Error('lib/ is missing; run `npm run build` before `npm run verify:dsh`')
  }

  const root = await mkdtemp(path.join(os.tmpdir(), `dsh-stage2-${scenario}-`))
  const home = path.join(root, 'home')
  const workspace = path.join(root, 'workspace')
  const policyDir = path.join(root, 'policy')
  const dataDir = path.join(root, 'data')
  const profileDir = path.join(home, 'profiles', 'stage2')
  const driverDir = path.join(root, 'stage2-driver')
  const reportPath = path.join(root, 'report.json')
  const validPolicyPath = path.join(root, 'valid-policy.json')
  const policyPath = scenario === 'workspace-policy'
    ? path.join(workspace, 'policy.json')
    : path.join(policyDir, 'policy.json')

  await mkdir(path.join(profileDir, 'node_modules'), { recursive: true })
  await mkdir(workspace, { recursive: true })
  await mkdir(policyDir, { recursive: true })
  await mkdir(driverDir, { recursive: true })
  const extraRules = []
  if (scenario === 'path-resolution') {
    let realOutside
    try {
      realOutside = await preparePathResolutionFixture(root, workspace)
    } catch (error) {
      await rm(root, { recursive: true, force: true }).catch(() => undefined)
      throw error
    }
    extraRules.push({
      id: 'deny-protected',
      match: { paths: [`${realOutside}/protected.txt`] },
      action: 'deny',
    })
  }
  const policy = validPolicy(extraRules)
  await writeFile(validPolicyPath, `${JSON.stringify(policy, null, 2)}\n`, 'utf8')
  if (scenario === 'bad-policy') {
    await writeFile(policyPath, '{"version": 1, "tenantId": "acme", "rules": [', 'utf8')
  } else {
    await writeFile(policyPath, `${JSON.stringify(policy, null, 2)}\n`, 'utf8')
  }

  await linkOrCopyPackage(projectRoot, path.join(profileDir, 'node_modules', 'dsh-access-grants'))

  await writeFile(path.join(profileDir, 'package.json'), `${JSON.stringify({
    name: 'dsh-profile-stage2',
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
    name: 'stage2-driver',
    private: true,
    type: 'module',
    main: 'index.mjs',
    exports: { '.': './index.mjs' },
  }, null, 2)}\n`, 'utf8')
  await cp(path.join(projectRoot, 'test', 'fixtures', 'stage2-driver.mjs'), path.join(driverDir, 'index.mjs'))
  const driverUrl = pathToFileURL(path.join(driverDir, 'index.mjs')).href

  const configLines = [
    `        tenantId: ${JSON.stringify('acme')}`,
    `        policyPath: ${JSON.stringify(policyPath)}`,
    `        dataDir: ${JSON.stringify(dataDir)}`,
    `        locale: ${JSON.stringify('en')}`,
    '        autoReloadPolicy: false',
    '        allowPolicyEdit: true',
    '        askGraceMs: 250',
    '        expirySweepIntervalMs: 60000',
    '        workspaceRoots:',
    `          - ${JSON.stringify(workspace)}`,
  ]
  await writeFile(path.join(profileDir, 'cordis.patch.yml'), [
    '- insert:',
    '    - id: access-grants',
    '      name: dsh-access-grants',
    '      config:',
    ...configLines,
    '    - id: stage2-driver',
    `      name: ${JSON.stringify(driverUrl)}`,
    '',
  ].join('\n'), 'utf8')

  return {
    dshCli, root, home, workspace, policyDir, dataDir, profileDir, reportPath,
    validPolicyPath, policyPath, scenario,
    keepTemp: options.keepTemp === true,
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
      try {
        const parsed = JSON.parse(await readFile(reportPath, 'utf8'))
        await new Promise(resolve => setTimeout(resolve, 200))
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

async function runPhase(harness, envExtra = {}, options = {}) {
  await rm(harness.reportPath, { force: true })
  const env = {
    ...process.env,
    DSH_HOME: harness.home,
    STAGE2_REPORT: harness.reportPath,
    STAGE2_WORKSPACE: harness.workspace,
    STAGE2_SCENARIO: harness.scenario,
    STAGE2_VALID_POLICY: harness.validPolicyPath,
    ...envExtra,
  }
  const child = spawnDsh(harness.dshCli, ['--profile', 'stage2', '--no-open', '--port', '0'], env)
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8')
  child.stderr?.setEncoding('utf8')
  child.stdout?.on('data', (chunk) => { stdout += chunk })
  child.stderr?.on('data', (chunk) => { stderr += chunk })
  try {
    const report = await waitForReport(harness.reportPath, child, options.timeoutMs ?? 30000)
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

function prefixChecks(checks, prefix) {
  return (checks ?? []).map(check => ({ ...check, name: `${prefix}: ${check.name}` }))
}

async function runSimpleScenario(scenario, options) {
  const harness = await prepareHarness(scenario, options)
  try {
    const phase = await runPhase(harness, {}, options)
    return { report: phase.report, stdout: phase.stdout, stderr: phase.stderr, root: harness.root }
  } finally {
    if (!harness.keepTemp) await rm(harness.root, { recursive: true, force: true })
  }
}

async function runMainAndResume(options) {
  const harness = await prepareHarness('main', options)
  let stdout = ''
  let stderr = ''
  try {
    const main = await runPhase(harness, {}, options)
    stdout += main.stdout
    stderr += main.stderr
    const checks = prefixChecks(main.report.checks, 'main')
    let phases = [{ scenario: 'main', ok: main.report.ok === true, checks: main.report.checks ?? [], fatal: main.report.fatal ?? null }]
    if (main.report.ok === true && typeof main.report.resumeSessionId === 'string') {
      const resume = await runPhase(harness, {
        STAGE2_SCENARIO: 'resume',
        STAGE2_RESUME_SESSION_ID: main.report.resumeSessionId,
      }, options)
      stdout += resume.stdout
      stderr += resume.stderr
      checks.push(...prefixChecks(resume.report.checks, 'resume'))
      phases.push({ scenario: 'resume', ok: resume.report.ok === true, checks: resume.report.checks ?? [], fatal: resume.report.fatal ?? null })
      if (resume.report.ok !== true) {
        phases[phases.length - 1].fatal = resume.report.fatal ?? 'resume scenario failed'
      }
    }
    return {
      report: {
        ok: checks.length > 0 && checks.every(check => check.ok),
        scenario: 'main+resume',
        checks,
        phases,
      },
      stdout,
      stderr,
      root: harness.root,
    }
  } finally {
    if (!harness.keepTemp) await rm(harness.root, { recursive: true, force: true })
  }
}

/**
 * Run all Stage 2 real DSH composition checks.
 * @returns {Promise<{ ok: boolean, report: object, stdout: string, stderr: string }>}
 */
export async function verifyDsh(options = {}) {
  const results = []
  const run = async (label, fn) => {
    try {
      const result = await fn()
      results.push({ label, ...result, ok: result.report.ok === true })
    } catch (error) {
      results.push({
        label,
        ok: false,
        report: {
          ok: false,
          fatal: error instanceof Error ? (error.stack ?? error.message) : String(error),
          checks: [],
        },
        stdout: error && typeof error === 'object' ? String(error.stdout ?? '') : '',
        stderr: error && typeof error === 'object' ? String(error.stderr ?? '') : '',
      })
    }
  }

  await run('main+resume', () => runMainAndResume(options))
  await run('bad-policy', () => runSimpleScenario('bad-policy', options))
  await run('workspace-policy', () => runSimpleScenario('workspace-policy', options))
  await run('path-resolution', () => runSimpleScenario('path-resolution', options))

  const checks = results.flatMap(result => prefixChecks(result.report.checks ?? [], result.label))
  const phases = results.map(result => ({
    scenario: result.label,
    ok: result.ok,
    fatal: result.report.fatal ?? null,
    checks: result.report.checks ?? [],
  }))
  const stdout = results.map(result => result.stdout).filter(text => text.trim() !== '').join('\n')
  const stderr = results.map(result => result.stderr).filter(text => text.trim() !== '').join('\n')
  return {
    ok: results.every(result => result.ok) && checks.length > 0 && checks.every(check => check.ok),
    report: {
      ok: results.every(result => result.ok) && checks.length > 0 && checks.every(check => check.ok),
      scenario: 'stage2',
      checks,
      phases,
    },
    stdout,
    stderr,
  }
}

if (isMain()) {
  try {
    const result = await verifyDsh({ keepTemp: process.argv.includes('--keep-temp') })
    for (const check of result.report.checks ?? []) {
      console.log(`${check.ok ? 'PASS' : 'FAIL'} ${check.name}`)
      if (!check.ok) console.log(`  ${check.error}`)
    }
    for (const phase of result.report.phases ?? []) {
      if (!phase.ok) console.log(`FATAL [${phase.scenario}] ${phase.fatal ?? 'scenario failed'}`)
    }
    if (result.stderr.trim() !== '') console.log(`--- DSH stderr ---\n${result.stderr}`)
    console.log(`verify:dsh ${result.ok ? 'OK' : 'FAILED'}`)
    process.exitCode = result.ok ? 0 : 1
  } catch (error) {
    console.error(`verify:dsh failed: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`)
    process.exitCode = 1
  }
}
