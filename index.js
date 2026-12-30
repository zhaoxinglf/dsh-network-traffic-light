import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

/**
 * Host half of the network traffic light bundle. On the Windows desktop app it
 * probes the network and drives the taskbar overlay helper. The Client module
 * owns the in-page indicator.
 */

const PROBE_URLS = [
  'https://www.baidu.com/favicon.ico',
  'https://www.deepseek.com/favicon.ico',
  'https://connectivitycheck.gstatic.com/generate_204',
]
const PROBE_INTERVAL_MS = 5000
const PROBE_TIMEOUT_MS = 4000
const CONGESTED_AFTER_MS = 800
const HELPER_MAX_RESTARTS = 3
const HELPER_RESTART_DELAY_MS = 3000
const BUNDLE_DIR = dirname(fileURLToPath(import.meta.url))
const TASKBAR_HELPER = join(BUNDLE_DIR, 'taskbar-helper.exe')

/** Only the packaged Windows desktop host has an interactive taskbar. */
function isWindowsDesktop() {
  return process.platform === 'win32' && typeof process.versions.electron === 'string'
}

/** A standalone Network Traffic Light owns the taskbar overlay when it is running. */
function isStandaloneRunning() {
  try {
    const systemRoot = process.env.SystemRoot || process.env.windir || 'C:\\Windows'
    const tasklist = join(systemRoot, 'System32', 'tasklist.exe')
    const result = spawnSync(tasklist, ['/FI', 'IMAGENAME eq NetworkTrafficLight.exe', '/NH'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 5000,
    })
    return !result.error
      && typeof result.stdout === 'string'
      && result.stdout.toLowerCase().includes('networktrafficlight.exe')
  } catch {
    return false
  }
}

/**
 * @param ctx - Host plugin context.
 */
export function apply(ctx) {
  if (!isWindowsDesktop()) return
  if (isStandaloneRunning()) {
    console.info('network-traffic-light: standalone Network Traffic Light is running; taskbar helper deferred')
    return
  }

  ctx.effect(() => {
    const tempDir = mkdtempSync(join(tmpdir(), 'dsh-network-traffic-light-'))
    const statusPath = join(tempDir, 'status.json')
    let disposed = false
    let helper = null
    let helperRestartTimer = null
    let helperRestarts = 0
    let probeTimer = null
    const controllers = new Set()

    function publish(status, latency) {
      if (disposed) return
      try {
        writeFileSync(statusPath, JSON.stringify({ status, latency }), 'utf8')
      } catch (error) {
        console.error('network-traffic-light: could not write taskbar status', error)
      }
    }

    function scheduleHelperRestart() {
      if (disposed || helper !== null || helperRestartTimer !== null) return
      if (helperRestarts >= HELPER_MAX_RESTARTS) return
      helperRestarts += 1
      helperRestartTimer = setTimeout(() => {
        helperRestartTimer = null
        startHelper()
      }, HELPER_RESTART_DELAY_MS)
    }

    function startHelper() {
      if (disposed || helper !== null) return
      let child
      let stderr = ''
      try {
        child = spawn(TASKBAR_HELPER, [
          '-StatusFile',
          statusPath,
          '-ParentPid',
          String(process.pid),
        ], {
          windowsHide: true,
          stdio: ['ignore', 'ignore', 'pipe'],
        })
      } catch (error) {
        console.error('network-traffic-light: taskbar helper could not start', error)
        scheduleHelperRestart()
        return
      }

      helper = child
      child.stderr.setEncoding('utf8')
      child.stderr.on('data', (chunk) => {
        stderr = (stderr + chunk).slice(-2000)
      })
      child.once('error', (error) => {
        if (helper === child) helper = null
        if (disposed) return
        console.error('network-traffic-light: taskbar helper failed', error)
        scheduleHelperRestart()
      })
      child.once('exit', (code, signal) => {
        if (helper === child) helper = null
        if (disposed) return
        const detail = stderr.trim()
        console.error('network-traffic-light: taskbar helper exited', code, signal, detail)
        scheduleHelperRestart()
      })
    }

    async function measure(url, controller) {
      const timeout = setTimeout(() => { controller.abort() }, PROBE_TIMEOUT_MS)
      const started = performance.now()
      try {
        await fetch(url, {
          method: 'GET',
          redirect: 'follow',
          headers: { 'cache-control': 'no-cache' },
          signal: controller.signal,
        })
        return { ok: true, latency: performance.now() - started }
      } catch {
        return { ok: false, latency: Infinity }
      } finally {
        clearTimeout(timeout)
      }
    }

    function probeRound() {
      return new Promise((resolve) => {
        if (PROBE_URLS.length === 0) {
          resolve({ ok: false, latency: Infinity })
          return
        }
        let remaining = PROBE_URLS.length
        let settled = false
        const batch = PROBE_URLS.map(() => new AbortController())
        for (const controller of batch) controllers.add(controller)

        const finish = (result) => {
          if (settled) return
          settled = true
          for (const controller of batch) controller.abort()
          for (const controller of batch) controllers.delete(controller)
          resolve(result)
        }

        PROBE_URLS.forEach((url, index) => {
          void measure(url, batch[index]).then((result) => {
            if (settled) return
            if (result.ok) {
              finish(result)
              return
            }
            remaining -= 1
            if (remaining === 0) finish({ ok: false, latency: Infinity })
          })
        })
      })
    }

    async function probe() {
      if (disposed) return
      const startedAt = Date.now()
      try {
        const result = await probeRound()
        if (disposed) return
        if (!result.ok) {
          publish('offline', null)
        } else {
          const latency = Math.max(0, Math.round(result.latency))
          publish(latency > CONGESTED_AFTER_MS ? 'congested' : 'good', latency)
        }
      } catch (error) {
        if (!disposed) {
          console.error('network-traffic-light: taskbar probe failed', error)
          publish('offline', null)
        }
      } finally {
        if (!disposed) {
          probeTimer = setTimeout(() => {
            probeTimer = null
            void probe()
          }, Math.max(0, PROBE_INTERVAL_MS - (Date.now() - startedAt)))
        }
      }
    }

    publish('checking', null)
    startHelper()
    void probe()

    return () => {
      disposed = true
      if (helperRestartTimer !== null) {
        clearTimeout(helperRestartTimer)
        helperRestartTimer = null
      }
      if (probeTimer !== null) {
        clearTimeout(probeTimer)
        probeTimer = null
      }
      for (const controller of controllers) controller.abort()
      controllers.clear()
      if (helper !== null) {
        const child = helper
        helper = null
        try { child.kill() } catch (error) {
          console.error('network-traffic-light: taskbar helper could not stop', error)
        }
      }
      try {
        rmSync(tempDir, { recursive: true, force: true })
      } catch (error) {
        console.error('network-traffic-light: could not remove taskbar temp directory', error)
      }
    }
  }, 'network-traffic-light: Windows taskbar overlay')
}
