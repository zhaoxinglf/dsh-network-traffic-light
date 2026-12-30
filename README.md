# Network traffic light / 网络状态红绿灯

在 DSH Web 界面的右下角显示一个红绿灯，并在 Windows 桌面版的任务栏上叠加一个更大的横向红绿灯。它是一个界面增强插件：不会创建模型请求，也不会读取会话、文件或页面内容。

## 安装

需要 DeepSeek Harness 0.2.2-rc.5 或更新版本（0.3.0 之前）。Windows 任务栏红绿灯需要 Windows 桌面版；普通浏览器里的 DSH Web 只显示界面红绿灯。

- 在 DSH 的“插件”页面启用实验性的“自定义插件索引”，在“发现”中添加索引 `https://cdn.dsh.so/market/index.json`（如果尚未添加），搜索 **Network Traffic Light** 或“网络状态红绿灯”并安装。
- 也可以直接从 GitHub 安装：`dsh plugin --profile <profile> add github:zhaoxinglf/dsh-network-traffic-light`
- 安装并启用后，DSH 右下角会显示界面红绿灯。Windows 桌面版会按需启动任务栏辅助程序；如果独立版 Network Traffic Light 已在运行，任务栏由独立版负责，插件只保留界面红绿灯。

## 状态

| 灯 | 状态 | 判定 |
| --- | --- | --- |
| 绿灯 | 网络良好 | 至少一个探测地址成功响应，且最快响应不超过 800 ms。 |
| 黄灯 | 网络拥堵 | 最快的成功响应超过 800 ms。 |
| 红灯 | 网络断开 | 浏览器报告离线，或所有探测地址都在超时前失败。任务栏红绿灯只按探测结果判定，不接收浏览器的离线事件。 |
| 全灭 | 正在检测 | 首次检测尚未完成。 |

任务栏上从左到右依次是红灯、黄灯、绿灯；当前状态对应的灯会高亮，其余两盏保持暗色。

每 5 秒发起一轮探测，并发请求以下三个小型公共文件。收到第一个成功响应就立即用它决定状态，并取消本轮其余请求；只有全部失败时才判定为红色（每个请求 4 秒超时）。请求不携带凭据、不使用缓存、不发送 Referer：

- `https://www.baidu.com/favicon.ico`
- `https://www.deepseek.com/favicon.ico`
- `https://connectivitycheck.gstatic.com/generate_204`

## 界面红绿灯

悬停红绿灯可查看当前状态与延迟，点击可立即重新检测。点击后的检测期间按钮会标记为忙碌并让当前点亮的灯轻微脉动，直到点击触发的检测有结果；若点击时后台已有一轮探测在运行，这一轮的结果仍可能先更新灯光，然后插件再补一轮点击触发的探测。忙碌期间标题中会出现“正在检测网络”。后台定时探测本身不会让灯光闪烁。

页面隐藏后不再开始新的探测轮次，重新可见时立即检测一次。切换离线/在线状态时也会立即更新。

## Windows 任务栏上的红绿灯

Windows 桌面版启用插件后，会在**主显示器的水平任务栏上**叠加一个横向的大号红绿灯。它不是通知区域（系统托盘）图标，不会出现在“选择哪些图标显示在任务栏上”的列表里。DSH 窗口最小化或隐藏到托盘时，它会继续显示和更新。

- 需要 Windows 桌面版和系统自带的 .NET Framework 4.8（Windows 10/11 默认包含）。普通浏览器里的 DSH Web 不会显示任务栏红绿灯。
- 插件运行期间会启动一个隐藏的任务栏辅助进程（`taskbar-helper.exe`）；插件停用或 DSH 退出时该进程会结束。如果系统中正在运行独立版 Network Traffic Light 后台程序，插件会跳过自己的任务栏红绿灯，避免出现两个灯；DSH 界面右下角的小红绿灯仍由本插件提供。
- 这是一个置顶、鼠标可穿透的覆盖层：它不抢焦点、不阻挡任务栏点击，但也不是真正嵌入资源管理器任务栏的控件。它通常位于任务栏“运行中应用”区域的右端，在通知区域左侧并避开 Windows 小组件；如果找不到应用区域，就退到通知区域左侧；如果找不到通知区域，则隐藏而不是猜测位置。窗口会覆盖其下方的任务栏内容：常见情况下是空白，但如果应用按钮已经排到应用区域右端，会覆盖最右侧的按钮，鼠标点击仍会穿透到下层。
- 任务栏红绿灯使用带金属描边的黑色圆角外壳和抗锯齿边缘；三盏灯不另加金属包边，未点亮的灯分别保持暗红、暗黄、暗绿；当前状态对应的灯有高亮核心、柔和光晕和左上角高光，便于一眼分辨。
- 只支持主显示器上的水平任务栏（任务栏在屏幕底部或顶部，宽度大于高度）。竖向任务栏下不显示；任务栏被全屏应用覆盖、被隐藏或自动隐藏时也会隐藏，恢复后重新出现。定位逻辑针对 Windows 10 的任务栏结构；Windows 11 未在本机实测，找不到应用区域时会退回通知区域左侧。
- 任务栏红绿灯本身只绘制三盏灯，没有右键菜单。将鼠标悬停在灯上约 0.25 秒后会显示信息悬浮窗，移开即隐藏；悬浮窗内容见下文。
- 任务栏红绿灯只依据自己的探测结果判定，不会收到浏览器的 online/offline 事件；它会在下一轮探测失败或超时后变红，最坏约 9–10 秒（最多约 5 秒等待下一轮、4 秒探测超时，外加辅助进程约 0.5 秒刷新），恢复后也会在下一轮探测变绿。
- 安全软件可能阻止未签名的辅助程序运行；如果任务栏红绿灯不出现，请检查安全策略。界面红绿灯不受影响。

### 任务栏悬浮窗

鼠标停在任务栏红绿灯上约 0.25 秒后，会在灯的上方（任务栏在顶部时显示在下方）显示一个置顶、鼠标可穿透、不抢焦点的信息面板；鼠标移开后隐藏。面板包含：

- 当前状态和延迟（顶部右侧显示颜色点、状态文字和毫秒数）。
- 最近 8 小时的延迟波动图：绿色为网络良好、黄色为网络拥堵、底部红色短刻度表示网络断开，纵轴为延迟（ms）。历史由 Host 每约 5 秒写入的探测结果组成，最多保留 8 小时；辅助进程刚启动时历史为空，会先显示“正在积累历史数据”，随后逐步填满。历史只保存在辅助进程内存中，插件重启后会重新累积。
- 实时网络：上行速度、下行速度和连接数，约每秒刷新一次。“上行/下行”是当前处于 Up 状态、非回环、非隧道的活动 IPv4 网络接口的发送/接收字节速率汇总；不包含 IPv6 流量，VPN/虚拟网卡可能导致重复计数。“连接数”是当前活动 TCP 连接数，不含 TIME_WAIT 状态。
- 悬浮窗文本跟随 Windows 显示语言（中文或英文）。

## 配置

界面红绿灯的探测地址、间隔、超时和拥堵阈值在 `client.js` 顶部的 `PROBE_URLS`、`PROBE_INTERVAL_MS`、`PROBE_TIMEOUT_MS`、`CONGESTED_AFTER_MS` 中；Windows 任务栏红绿灯的同名配置在 `index.js` 顶部。需要同时修改两处才能保持一致。修改后刷新页面；改动 Host 侧配置后还需要重启 DSH（或重新启用插件）。

任务栏红绿灯的辅助程序源码在 `tools/taskbar-helper.cs`，构建脚本为 `tools/build-taskbar-helper.ps1`。

## 判定说明与限制

- 延迟取本轮最先完成的成功请求的响应时间；因为先到的响应就是最快的成功响应。
- 红色表示探测目标全部不可达；如果所在网络屏蔽了全部三个探测地址，即使其他网络可用，也会显示红色。
- 黄灯是“响应明显变慢”的近似判断，不等同于带宽或丢包测量。
- 探测地址列表为空时按无可用目标处理，显示红灯。
- 界面红绿灯位于整个窗口的右下角，会覆盖该位置的少量界面内容。
- 全屏右侧面板和侧边栏抽屉出现时会暂时盖住界面红绿灯，关闭后恢复显示。
- 界面红绿灯只支持中文和英文，其他界面语言使用英文回退。
- 界面红绿灯和任务栏红绿灯分别由浏览器和 Host 独立探测，网络栈和代理处理不同，可能显示不一致的结果。
- 任务栏红绿灯是独立覆盖层，不会替换或合并 DSH 自己的任务栏按钮。

## English

Shows a traffic light in the bottom-right corner of the DSH Web GUI and, in the Windows desktop app, a larger horizontal traffic light overlaid on the primary taskbar. It is a UI enhancement plugin: it creates no model requests and reads no sessions, files, or page content.

## Installation

Requires DeepSeek Harness 0.2.2-rc.5 or newer (before 0.3.0). The taskbar traffic light requires the Windows desktop app; browser-only DSH Web shows the in-page light.

- In DSH, enable the experimental custom plugin index, add `https://cdn.dsh.so/market/index.json` under Discover if it is not already present, search for **Network Traffic Light**, and install it.
- Or install it directly from GitHub: `dsh plugin --profile <profile> add github:zhaoxinglf/dsh-network-traffic-light`
- Once enabled, the in-page light appears in the bottom-right corner of DSH. On the Windows desktop app the helper is started as needed; if the standalone Network Traffic Light app is already running, it owns the taskbar light and the plugin keeps only the in-page light.

Every five seconds it starts a round of probes to the three small public URLs listed above. The first successful response decides the state immediately and the remaining requests in that round are cancelled; only when every probe fails is the state red (four-second timeout per request). Hover the in-app light for status and latency; click it to check now. A click-triggered check marks the button busy and pulses the currently lit light until that check settles; if a background round is already running, that round can update the light before the extra click-triggered round finishes. Background polling itself does not blink the light. Green/amber switch at 800 ms; red means every probe target is unreachable or the browser reports offline. An empty probe list is treated as no reachable target and shows red.

The Windows taskbar display is a horizontal red-amber-green light on the primary monitor, normally at the right end of the running-app area and never inside the notification area, and is not a notification-area (system tray) icon. It stays visible while the DSH window is minimized or hidden to the tray. It requires the Windows desktop app and the built-in .NET Framework 4.8. While the plugin is active, a hidden helper process (`taskbar-helper.exe`) runs and ends when the plugin is disabled or DSH exits. If the standalone Network Traffic Light background app is running, the plugin skips that taskbar helper to avoid duplicate indicators; the in-app light remains available. The indicator is a topmost, click-through overlay: it does not take focus or block clicks, but it is not a control embedded in the taskbar itself. It normally sits at the right end of the taskbar's running-app area, clear of the notification area and Windows widgets; if that area is unavailable it falls back to just left of the notification area, and if the notification-area anchor is unavailable it hides rather than guesses a position. It covers whatever is underneath—usually empty taskbar space, but if app buttons extend to the right end of that area it can cover the rightmost buttons while clicks still pass through. The taskbar indicator uses an antialiased black rounded housing with a metallic rim; the three lamps have no extra metallic bezels and unlit lamps keep their dark red, dark amber, and dark green colors, while the lamp for the current state has a bright core, soft glow, and top-left highlight. It is shown only on a horizontal taskbar on the primary monitor; it is hidden for a vertical taskbar, when the taskbar is hidden or auto-hidden, or when a fullscreen app covers the taskbar, and returns when the condition clears. Placement targets the Windows 10 taskbar structure; Windows 11 is untested here and will use the left-of-notification-area fallback if the app area is not found. The three lamps themselves show no text; hovering the light for about 0.25 seconds opens a click-through, non-activating details panel and moving away hides it. The taskbar light judges only its own probe results and receives no browser online/offline event; after a disconnect it turns red when a later probe round fails or times out—worst case roughly 9–10 seconds (up to about five seconds until the next round, four seconds of probe timeout, and up to about half a second for the helper to refresh)—and turns green again on the next successful round. Security software may block the unsigned helper; if the taskbar light does not appear, check your security/endpoint policy—the in-app light is unaffected.

The hover panel shows the current status and latency, a latency chart for the past eight hours, live upload and download speeds, and the active TCP connection count. The chart is fed by the Host's probe results, sampled about every five seconds and kept for up to eight hours; history starts empty when the taskbar helper starts and is held in memory only, so restarting the plugin resets it. Green chart segments mean good, amber segments mean congested, and short red ticks along the bottom mark offline results. The live values refresh about once a second. Upload/download speeds sum IPv4 traffic across active non-loopback, non-tunnel network interfaces; IPv6 traffic is not included and VPN or virtual adapters can cause double counting. The connection count is active TCP connections and excludes TIME_WAIT entries. Panel text follows the Windows display language (Chinese or English), and the panel itself is click-through and non-activating.

The taskbar and in-app indicators use the same probe endpoints, interval, timeout, and congestion threshold, configured separately at the top of `index.js` and `client.js`. Change both to keep them aligned; a page refresh picks up client changes, and Host-side changes require restarting DSH or re-enabling the plugin. The taskbar helper source is `tools/taskbar-helper.cs` and its build script is `tools/build-taskbar-helper.ps1`.

The in-app light is covered by fullscreen right-sidebar panels and the sidebar drawer until they close. The window's bottom-right corner also overlays a small amount of interface content. The taskbar indicator is a separate overlay and does not replace DSH's own taskbar button. Probe status is an approximation: amber means the fastest response is slow, not a measurement of bandwidth or packet loss; red means no probe target responded, which can also happen when the network blocks all three targets.

## License

MIT License. See [LICENSE](LICENSE).
