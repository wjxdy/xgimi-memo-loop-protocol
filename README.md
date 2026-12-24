# XGIMI Memo Loop 蓝牙协议

极米「记得」L1 录音手环（蓝牙名 XGIMI Memo Loop，型号 MP001）的蓝牙协议逆向：协议文档、编解码库和抓包解析工具。
有了它，不用官方 App 也能自己收录音、开关录音、读电量、调提示灯和震动。

*Unofficial reverse-engineered Bluetooth protocol for the XGIMI Memo Loop (极米记得 L1) wearable recorder: spec, stdlib-only Python codec, and a pcap decoder. Docs are in Chinese.*

| 能做什么 | 状态 |
|---|---|
| 实时收录音（连着时边录边传） | ✅ 真机验证 |
| 补传离线录音（断开时录的） | ✅ 真机验证 |
| 停录 / 开录，读当前是否在录 | ✅ 真机验证 |
| 读电量、充电状态、型号、固件版本 | ✅ 真机验证 |
| 提示灯、震动三档 | ✅ 真机验证 |
| 定时不录音：手环自己到点停、过后接着录 | ✅ 真机验证 |
| 固件升级、Android 直连 | ❌ 没研究 |

验证环境：固件 1.0.1.285，iPhone，2026 年 12 月。其他固件可能不同。

## 内容

- [docs/protocol.md](docs/protocol.md)：协议说明，每条消息长什么样
- [docs/how.md](docs/how.md)：逆向过程，怎么抓包、怎么一层层拆开、怎么确认没猜错
- [memoloop.py](memoloop.py)：编解码库，只用 Python 标准库
- [decode_pcap.py](decode_pcap.py)：把蓝牙抓包还原成命令记录和能播放的录音

## 用法

解析自己的抓包（需要 Wireshark 自带的 `tshark`）：

```sh
python3 decode_pcap.py capture.pcapng --audio out/
```

```
手机→手环 9c fl=01 seq=17 开录前检查
手环→手机 9c fl=01 seq=17 开录前检查 {'blockers': 0, 'storage_full': 0}
手机→手环 32 fl=01 seq=19 停录 / 开录 1
手环→手机 3c fl=01 seq=203 录音状态上报 1
```

在代码里用：

```python
import memoloop as m

m.encode(0x32, m.u8(0), seq=1)          # 停录，写进 protocol02
m.encode(0xa1, m.u8(3), seq=2)          # 请求补传离线录音
m.encode(0x3b, m.quiet_hours(('23:00', '07:00')), seq=3)   # 每天这段时间不录音；不带参数就是关掉

live = m.Live()                          # protocol01 收到的字节随到随喂，半条消息会自己接上
frames = [f for _, fs in live.feed(data) for f in fs]
open('a.opus', 'wb').write(m.ogg(frames))
```

跑测试：`python3 -m unittest discover tests`（全是编造的数据）。

## 自己写 iPhone App 时要注意

- 用 `ExternalAccessory` 框架，三个协议名写进 `UISupportedExternalAccessoryProtocols`；要后台收录音，再加后台模式 `external-accessory`。自己签名装机可以用，上架 App Store 需要厂商的 MFi 授权。
- **先落盘再说**：录音传给手机后，手环不再保留。写不进文件就等于丢了。
- 官方 App 和自己的 App 别同时开，谁先连上录音就归谁。
- 停录以后手环不再来数据，iOS 不会唤醒后台 App，所以别靠 App 准点停录和恢复，把时段写进手环（`3b`）让它自己来。
- 没见过的命令号不要挨个试，里面有恢复出厂。

## 说明

个人学习和互操作研究，与极米没有关系，也没有得到它的认可。仓库里不含官方 App、固件、真实录音和原始抓包。请只用在自己的设备上；录别人说话之前，先确认对方知情，并遵守当地法律。

MIT License
