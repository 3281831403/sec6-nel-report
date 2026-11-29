sec6-nel-report
===============

评审连问：NEL 策略键换成大写，整段会不会被丢？max_age 不写，是否按 0 算、永不上报？采样率填 1.5 或 -0.2 也照收、采样点用 URL 长度取模，同一 URL 还稳定吗？结论：头名大小写不敏感，策略内键名折小写，等号与逗号两侧允许空白；report_to 须双引号字符串并去引号，缺失记 report-to-missing 并使策略失效；max_age 须纯数字、缺省 86400 秒，非法记 nel-invalid 并使策略失效；success_fraction 缺省 0.0、failure_fraction 缺省 1.0，须在 0 与 1 之间，越界记 fraction-invalid 回落缺省；同键重复记 duplicate-key 并使策略失效，未知键记 unknown-key 但不影响有效性。采样：max_age 为 0 永不上报；按成败取对应采样率，0 不报、1 必报，中间值用请求 URL 的稳定 32 位 FNV-1a 哈希对 1000 取模再除以 1000 得采样点，同一 URL 恒定且不用随机数。缺请求地址的记录报错。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |