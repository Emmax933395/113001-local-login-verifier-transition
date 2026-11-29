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
