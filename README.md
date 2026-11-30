# 养殖场账号口令校验切换与分端接续

`records/` 中的资料供线下核对。人员、地点、设备和材料均为合成代号。每份 JSON 是对象数组，`id` 在文件内唯一。时间使用同一业务时钟的相对分钟。班次、证明或任命的结束时刻不计入有效时段。资料中没有标注结束时间的任职或限期表示尚未登记结束。

- `accounts.json` 存放合成账号、旧校验值占位及参数。
- `terminals.json` 存放分点兼容与同步事实。
- `sessions.json` 存放普通会话及过往签认。

`accounts.json` 中的 `synthetic_sample` 用于在本地验证样本对应关系。`salt_hex` 和 `verifier_hex` 为十六进制。口令按 UTF-8 编码，两套参数写在同一份资料中。

采用 Python 3.11.2 标准库。可以在项目目录运行：

```sh
python3 -m unittest -v
python3 inspect_records.py
```

查看单个来源可用 `--source`，切换一组资料目录可用 `--directory`。这个入口仅核对已经提供的记录编号。

## 口令校验切换

`access_transition.py` 用上面两份口令样本和两套已批准参数演示过渡：

- `authenticate` 只按该终端已收到的参数与已观察到的代核对当前记录；观察不到当前
  记录的分点暂停该账号新登录（`stale` / `profile-unsupported`）。
- `begin_upgrade` 必须先通过当前口令校验；`complete_upgrade` 若发现账号已被
  另一端的口令变更推进，则返回 `superseded`，不覆盖新记录。
- `change_password` 成立即取代旧校验记录；`acknowledge` 只让本端接受新代，
  不影响其他端能接的请求。`deliver_profile` 模拟分点过后收到新参数配置。
- 尚有效的普通会话仍可用 `request(..., 'view', now)` 查看公开排班；`sign` 与
  `register` 须再次核验当前口令，未同步时返回 `pending-sync`，需要重新登录时
  返回 `relogin-required`。
- 变更前的签认事实保留在 `signed_facts`；`pending_confirmations` 与
  `confirm` 供主管办理同步确认和登记补办。
- `audit_view` 只给出待迁移终端、参数版本和可继续办理的入口，不含校验值、盐或口令。

账号归属只按账号记录中的 `person`；两个显示名相同但 `person` 不同的档案不会合并。
