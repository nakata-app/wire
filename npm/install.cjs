#!/usr/bin/env node
// Postinstall for the wire wrapper package.
//
// Detects the platform, finds the matching native binary from optionalDependencies,
// and places it over bin/wire.exe placeholder. After this runs, `wire` execs
// the native binary directly, with no Node.js process resident.
//
// Platform map duplicated in cli-wrapper.cjs, keep in sync.

const { copyFileSync, linkSync, unlinkSync, chmodSync, readFileSync, writeFileSync, statSync } = require('fs')
const { arch } = require('os')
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
    const r = require('child_process').spawnSync('sysctl', ['-n', 'sysctl.proc_translated'], { encoding: 'utf8' })
    if (r.stdout?.trim() === '1') cpu = 'arm64'
  }
  if (platform === 'win32' && cpu === 'arm64') cpu = 'x64'
  return platform + '-' + cpu
}

function placeBinary(src, dest) {
  try {
    linkSync(src, dest)
  } catch (err) {
    if (err.code === 'EEXIST') {
      const stub = statSync(dest).size < 4096 ? readFileSync(dest) : null
      unlinkSync(dest)
      try {
        linkSync(src, dest)
      } catch {
        try {
          copyFileSync(src, dest)
        } catch (copyErr) {
          if (stub) {
            try { writeFileSync(dest, stub, { mode: 0o755 }) } catch { /* ignore */ }
          }
          throw copyErr
        }
      }
    } else if (err.code === 'EXDEV' || err.code === 'EPERM') {
      copyFileSync(src, dest)
    } else {
      throw err
    }
  }
  if (process.platform !== 'win32') chmodSync(dest, 0o755)
}

function main() {
  const platformKey = getPlatformKey()
  const info = PLATFORMS[platformKey]
  if (!info) {
    console.error(`[${WRAPPER_NAME} postinstall] Unsupported platform: ${process.platform} ${arch()}`)
    console.error(`  Supported: ${Object.keys(PLATFORMS).join(', ')}`)
    return
  }

  let src
  try {
    const pkgDir = path.dirname(require.resolve(info.pkg + '/package.json'))
    src = path.join(pkgDir, info.bin)
  } catch {
    console.error(`[${WRAPPER_NAME} postinstall] Native package "${info.pkg}" not found.`)
    console.error('  This happens with --omit=optional or when the download failed.')
    console.error('  Fallback: node ' + path.join(__dirname, 'cli-wrapper.cjs'))
    return
  }

  const dest = path.join(__dirname, 'bin', 'wire.exe')
  try {
    placeBinary(src, dest)
  } catch (err) {
    console.error(`[${WRAPPER_NAME} postinstall] Failed to place binary: ${err.message}`)
    console.error('  Fallback: node ' + path.join(__dirname, 'cli-wrapper.cjs'))
    process.exitCode = 1
  }
}

main()
