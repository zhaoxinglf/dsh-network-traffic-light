window.__ModuleLoader__.load({
  id: 'dsh-network-traffic-light',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const NS = 'networkTrafficLight'
    const zh = {
      'net.checking': '正在检测网络',
      'net.good': '网络良好',
      'net.congested': '网络拥堵',
      'net.offline': '网络断开',
      'net.latency': '延迟 {ms} 毫秒',
      'net.checkNow': '点击立即检测',
      'net.title.withLatency': '{status} · {latency} · {action}',
      'net.title.noLatency': '{status} · {action}',
      'net.aria.withLatency': '{status}。{latency}。{action}',
      'net.aria.noLatency': '{status}。{action}',
    }
    const en = {
      'net.checking': 'Checking network',
      'net.good': 'Network is good',
      'net.congested': 'Network is congested',
      'net.offline': 'Network is disconnected',
      'net.latency': 'latency {ms} ms',
      'net.checkNow': 'Click to check now',
      'net.title.withLatency': '{status} · {latency} · {action}',
      'net.title.noLatency': '{status} · {action}',
      'net.aria.withLatency': '{status}. {latency}. {action}',
      'net.aria.noLatency': '{status}. {action}',
    }

    // Probe endpoints, frequency, timeouts and the congestion threshold live
    // here. All requests are tiny public files; no page data is sent.
    const PROBE_URLS = [
      'https://www.baidu.com/favicon.ico',
      'https://www.deepseek.com/favicon.ico',
      'https://connectivitycheck.gstatic.com/generate_204',
    ]
    const PROBE_INTERVAL_MS = 5000
    const PROBE_TIMEOUT_MS = 4000
    const CONGESTED_AFTER_MS = 800

    const STATUS_KEYS = {
      checking: 'net.checking',
      good: 'net.good',
      congested: 'net.congested',
      offline: 'net.offline',
    }

    const LIGHTS = [
      { status: 'offline', color: 'var(--dsw-alias-state-error-primary)' },
      { status: 'congested', color: 'var(--dsw-alias-state-warn-primary)' },
      { status: 'good', color: 'var(--dsw-alias-state-success-primary)' },
    ]

    const CSS_TEXT = `
.dsh-ntl-traffic-light {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: 1px solid var(--dsw-alias-border-l3);
  border-radius: 999px;
  corner-shape: round;
  background: var(--dsw-alias-tooltip-bg);
  box-shadow: var(--dsw-elevation-panel);
  cursor: pointer;
  line-height: 0;
  pointer-events: auto;
  -webkit-tap-highlight-color: transparent;
}
/* Extend the hit target beyond the visible 16 x 40 housing. */
.dsh-ntl-traffic-light::before {
  content: '';
  position: absolute;
  inset: -4px;
}
.dsh-ntl-traffic-light:hover {
  border-color: var(--dsw-alias-border-l4);
}
.dsh-ntl-traffic-light:focus-visible {
  outline: 2px solid var(--dsw-focus-ring-color, var(--dsw-alias-state-business-primary));
  outline-offset: 2px;
}
.dsh-ntl-light {
  corner-shape: round;
}
.dsh-ntl-traffic-light[aria-busy='true'] .dsh-ntl-light[data-lit='true'] {
  animation: dsh-ntl-pulse 1000ms ease-in-out infinite;
}
.dsh-ntl-traffic-light[aria-busy='true'][data-network-status='checking'] .dsh-ntl-light {
  animation: dsh-ntl-pulse-dim 1000ms ease-in-out infinite;
}
@keyframes dsh-ntl-pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.45; }
}
@keyframes dsh-ntl-pulse-dim {
  0%, 100% { opacity: 0.5; }
  50% { opacity: 0.85; }
}
@media (prefers-reduced-motion: reduce) {
  .dsh-ntl-traffic-light,
  .dsh-ntl-traffic-light * {
    transition: none !important;
    animation: none !important;
  }
}
`

    const SR_ONLY_STYLE = {
      position: 'absolute',
      width: 1,
      height: 1,
      padding: 0,
      margin: -1,
      overflow: 'hidden',
      clip: 'rect(0 0 0 0)',
      whiteSpace: 'nowrap',
      border: 0,
    }

    function createStatusStore(initial) {
      let snapshot = initial
      const listeners = new Set()
      return {
        getSnapshot: () => snapshot,
        subscribe: (listener) => {
          listeners.add(listener)
          return () => { listeners.delete(listener) }
        },
        set(patch) {
          const next = { ...snapshot, ...patch }
          if (
            snapshot.status === next.status
            && snapshot.latency === next.latency
            && snapshot.pending === next.pending
          ) return
          snapshot = next
          for (const listener of [...listeners]) {
            try {
              listener()
            } catch (error) {
              console.error('network-traffic-light: status subscriber failed', error)
            }
          }
        },
      }
    }

    function initialStatus() {
      const offline = typeof navigator !== 'undefined' && navigator.onLine === false
      return { status: offline ? 'offline' : 'checking', latency: null, pending: true }
    }

    function createMonitor(store) {
      let disposed = false
      let timer = null
      let running = false
      let queued = false
      let queuedManual = false
      let changeEpoch = 0
      const controllers = new Set()

      const online = () => typeof navigator === 'undefined' || navigator.onLine !== false
      const hidden = () => typeof document !== 'undefined' && document.hidden === true

      function schedule(delay) {
        if (timer !== null) {
          clearTimeout(timer)
          timer = null
        }
        if (disposed || hidden()) return
        timer = setTimeout(() => {
          timer = null
          void probe()
        }, delay)
      }

      function request(delay = 0, isManual = false) {
        if (disposed) return
        if (isManual) {
          store.set({ pending: true })
          if (running) {
            queued = true
            queuedManual = true
            return
          }
          schedule(delay)
          return
        }
        if (running) {
          queued = true
          return
        }
        schedule(delay)
      }

      async function measure(url, controller) {
        const timeout = setTimeout(() => { controller.abort() }, PROBE_TIMEOUT_MS)
        const started = performance.now()
        try {
          await fetch(url, {
            method: 'GET',
            mode: 'no-cors',
            cache: 'no-store',
            credentials: 'omit',
            referrerPolicy: 'no-referrer',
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
        if (disposed || running || hidden()) return
        running = true
        queuedManual = false
        const epoch = changeEpoch
        const startedAt = Date.now()
        try {
          if (!online()) {
            store.set({ status: 'offline', latency: null, pending: queuedManual })
            return
          }
          const result = await probeRound()
          if (disposed || epoch !== changeEpoch) return
          if (!online()) {
            store.set({ status: 'offline', latency: null, pending: queuedManual })
            return
          }
          if (!result.ok) {
            store.set({ status: 'offline', latency: null, pending: queuedManual })
            return
          }
          const latency = Math.max(0, Math.round(result.latency))
          store.set({
            status: latency > CONGESTED_AFTER_MS ? 'congested' : 'good',
            latency,
            pending: queuedManual,
          })
        } catch (error) {
          if (!disposed && epoch === changeEpoch) {
            console.error('network-traffic-light: probe failed', error)
            store.set({ status: 'offline', latency: null, pending: queuedManual })
          }
        } finally {
          running = false
          if (disposed) return
          const elapsed = Date.now() - startedAt
          if (queued) {
            queued = false
            schedule(0)
          } else {
            schedule(Math.max(0, PROBE_INTERVAL_MS - elapsed))
          }
        }
      }

      const onOffline = () => {
        changeEpoch += 1
        for (const controller of controllers) controller.abort()
        store.set({ status: 'offline', latency: null, pending: queuedManual })
      }
      const onOnline = () => {
        changeEpoch += 1
        request(0)
      }
      const onVisibilityChange = () => {
        if (hidden()) {
          if (timer !== null) {
            clearTimeout(timer)
            timer = null
          }
          return
        }
        request(0)
      }

      if (typeof window !== 'undefined') {
        window.addEventListener('online', onOnline)
        window.addEventListener('offline', onOffline)
      }
      if (typeof document !== 'undefined') {
        document.addEventListener('visibilitychange', onVisibilityChange)
      }
      request(0)

      return {
        request,
        dispose() {
          disposed = true
          changeEpoch += 1
          if (timer !== null) {
            clearTimeout(timer)
            timer = null
          }
          for (const controller of controllers) controller.abort()
          controllers.clear()
          if (typeof window !== 'undefined') {
            window.removeEventListener('online', onOnline)
            window.removeEventListener('offline', onOffline)
          }
          if (typeof document !== 'undefined') {
            document.removeEventListener('visibilitychange', onVisibilityChange)
          }
        },
      }
    }

    function TrafficLight({ useStatus, refresh, t }) {
      const state = useStatus(snapshot => snapshot)
      const status = state.status
      const busy = state.pending === true
      const checking = status === 'checking'
      const statusText = t(STATUS_KEYS[status] ?? STATUS_KEYS.checking)
      const latencyText = state.latency === null ? null : t('net.latency', { ms: state.latency })
      let title
      let ariaLabel
      if (checking) {
        title = statusText
        ariaLabel = statusText
      } else {
        const action = busy ? t('net.checking') : t('net.checkNow')
        title = latencyText === null
          ? t('net.title.noLatency', { status: statusText, action })
          : t('net.title.withLatency', { status: statusText, latency: latencyText, action })
        ariaLabel = latencyText === null
          ? t('net.aria.noLatency', { status: statusText, action })
          : t('net.aria.withLatency', { status: statusText, latency: latencyText, action })
      }

      return h('div', {
        style: { position: 'absolute', right: 4, bottom: 4, pointerEvents: 'none' },
      },
        h('style', null, CSS_TEXT),
        h('button', {
          type: 'button',
          className: 'dsh-ntl-traffic-light',
          'data-network-status': status,
          'aria-busy': busy,
          title,
          'aria-label': ariaLabel,
          onClick: () => refresh(),
        }, h('span', {
          'aria-hidden': true,
          style: { display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2 },
        }, LIGHTS.map(light => h('span', {
          key: light.status,
          className: 'dsh-ntl-light',
          'data-lit': status === light.status ? 'true' : 'false',
          style: {
            width: 10,
            height: 10,
            borderRadius: '50%',
            background: light.color,
            opacity: status === light.status ? 1 : (checking ? 0.5 : 0.35),
            transition: 'opacity 180ms ease',
          },
        })))),
        h('span', {
          role: 'status',
          'aria-live': 'polite',
          style: SR_ONLY_STYLE,
        }, statusText)
      )
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        ctx.effect(
          () => ctx.locale.register(NS, { zh, en }),
          'network-traffic-light: locale',
        )

        const store = createStatusStore(initialStatus())
        const monitorRef = { current: null }
        ctx.effect(() => {
          const monitor = createMonitor(store)
          monitorRef.current = monitor
          return () => {
            monitor.dispose()
            if (monitorRef.current === monitor) monitorRef.current = null
          }
        }, 'network-traffic-light: monitor')

        ctx.slots.inject('shell.overlay', () => ctx.slots.register({
          name: 'shell.overlay',
          id: 'network-traffic-light',
          order: 100,
          locale: NS,
          inject: () => ({
            hooks: { status: store },
            refresh: () => { monitorRef.current?.request(0, true) },
          }),
        }, TrafficLight))
      },
    }
  },
})
