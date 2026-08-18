#!/usr/bin/env node
// Fallback launcher for the wire wrapper package.
//
// Normally postinstall (install.cjs) copies the native binary over bin/wire.exe
// and this file is never invoked. It exists for environments where postinstall did
// not run (--ignore-scripts): run `node cli-wrapper.cjs` and pay the Node overhead.
//
// Platform map duplicated in install.cjs, keep in sync.

const { spawnSync } = require('child_process')
const { arch, constants } = require('os')
const path = require('path')

const PACKAGE_PREFIX = 'wire'
const BINARY_NAME = 'wire'
const WRAPPER_NAME = require('./package.json').name

const PLATFORMS = {
  'darwin-arm64': { pkg: PACKAGE_PREFIX + '-darwin-arm64', bin: BINARY_NAME },
  'darwin-x64': { pkg: PACKAGE_PREFIX + '-darwin-x64', bin: BINARY_NAME },
  'linux-x64': { pkg: PACKAGE_PREFIX + '-linux-x64', bin: BINARY_NAME },
  'linux-arm64': { pkg: PACKAGE_PREFIX + '-linux-arm64', bin: BINARY_NAME },
  'win32-x64': { pkg: PACKAGE_PREFIX + '-win32-x64', bin: BINARY_NAME + '.exe' },
}

function getPlatformKey() {
  const platform = process.platform
  let cpu = arch()
  if (platform === 'darwin' && cpu === 'x64') {
    const r = spawnSync('sysctl', ['-n', 'sysctl.proc_translated'], { encoding: 'utf8' })
    if (r.stdout?.trim() === '1') cpu = 'arm64'
  }
  // Windows on ARM runs x64 binaries under emulation, so fall back to the x64
  // package there.
  if (platform === 'win32' && cpu === 'arm64') cpu = 'x64'
  return platform + '-' + cpu
}

function getBinaryPath() {
  const platformKey = getPlatformKey()
  const info = PLATFORMS[platformKey]
  if (!info) {
    console.error(`[${WRAPPER_NAME}] Unsupported platform: ${process.platform} ${arch()}. Supported: ${Object.keys(PLATFORMS).join(', ')}`)
    process.exit(1)
  }
  try {
    const pkgDir = path.dirname(require.resolve(info.pkg + '/package.json'))
    return path.join(pkgDir, info.bin)
  } catch {
    console.error(`[${WRAPPER_NAME}] Could not find native binary package "${info.pkg}". Try: npm install`)
    process.exit(1)
  }
}

function main() {
  const binaryPath = getBinaryPath()
  const result = spawnSync(binaryPath, process.argv.slice(2), {
    stdio: 'inherit',
    env: { ...process.env, WIRE_INSTALLED_VIA_NPM_WRAPPER: '1' },
  })
  if (result.error) {
    console.error(`[${WRAPPER_NAME}] Failed to execute native binary at ` + binaryPath)
    console.error('  ' + result.error.message)
    process.exit(1)
  }
  if (result.signal) {
    const signum = constants.signals[result.signal] ?? 0
    process.exit(128 + signum)
  } else {
    process.exit(result.status ?? 1)
  }
}

main()
