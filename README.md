# 模型安检官 · ModelGuard AI（PAYATHON 2026 Vibe Pay 参赛作品）

**下载 AI 模型权重前，1 秒拦截 CWE-502 Pickle 反序列化投毒后门。**

> 底层引擎采用纯 **MoonBit 1.0** 编写并编译为 JS/Wasm 的 [MoonPickle](https://github.com/qinshoudada666-svg/moonpickle) 零 Python 符号虚拟机；商业化收款完整集成 **支付宝 Vibe Pay（AI 网页应用收款）**，支持个人开发者合规收款与 SQLite 持久化幂等履约。

---

## 核心产品与变现闭环

| 层级 | 价格 | 交付权益 |
| :--- | :---: | :--- |
| **免费极速初检** | ¥0 | 拖拽 `.pkl/.pt/.pth/.ckpt` 或点击内置样本，毫秒级出判定（`SAFE`/`SUSPICIOUS`/`MALICIOUS`）、0–100 风险分、CWE-502 命中规则列表及前 12 行反汇编预览 |
| **单次深度体检报告** | ¥1.90 | 解锁当前模型完整字节码反汇编、中文攻击链逐条取证分析、修复建议、可打印 PDF 证书与 **SARIF 2.1.0**（可直接接入 GitHub Code Scanning） |
| **开发者安全次数包（20次）** | ¥9.90 | 永不过期 20 次深度审计额度（折合 ¥0.49/次），单次点击原子扣减 |
| **专业版买断授权（无限次）** | ¥29.90 | 一次买断，本工作区永久不限次深度审计与批量 SARIF 导出 |

---

## 支付宝 Vibe Pay（AI 网页应用收款）工程合规设计

严格遵循 `@alipay/alipay-aipay@2.0.1` 官方契约实现全链路收单与安全防护：

1. **下单接口**：`POST /api/pay/create` 调用 `alipaySdk.pageExec("alipay.trade.page.pay", "POST", ...)`，`product_code` 固定 `FAST_INSTANT_TRADE_PAY`，前端通过标准隐藏表单自动提交跳转支付宝收银台。
2. **同步回跳结果页**：`GET /pay/return` 展示清晰中性状态与订单核验进度，**绝不以同步回跳参数作为付款成功依据**，而是主动请求后端 `/api/pay/query/:outTradeNo` 核验。
3. **异步通知验签与幂等**：`POST /api/pay/notify` 独立挂载 `express.urlencoded({ extended: false })` 表单解析，先按 `app_id` 查找本地运行配置，调用 `alipaySdk.checkNotifySignV2` 验签，核对 `app_id` / `out_trade_no` / 定点数 `total_amount` / `seller_id`，过滤退款与关单通知，并通过 SQLite `notify_events(notify_id UNIQUE)` + 事务原子发放权益，返回纯文本 `success` / `fail`。
4. **主动查单 / 关单 / 退款 / 退款查询**：
   - `GET /api/pay/query/:outTradeNo`（`alipay.trade.query`，显式映射 `TRADE_SUCCESS`/`TRADE_FINISHED`/`WAIT_BUYER_PAY`/`TRADE_CLOSED`）
   - `POST /api/pay/close/:outTradeNo`（`alipay.trade.close`）
   - `POST /api/pay/refund/:outTradeNo`（`alipay.trade.refund`，基于 `BigInt` 分级十进制定点累计退款上限校验 + `out_request_no` 幂等）
   - `GET /api/pay/refund-query/:outTradeNo/:outRequestNo`（`alipay.trade.fastpay.refund.query`）
5. **沙箱与生产隔离**：默认优先读取受 `.gitignore` 保护的项目根 `.alipay-sandbox.json`；显式设置 `ALIPAY_MODE=production` 及正式环境变量后切换正式收款网关，绝不向前端或日志泄露私钥。

---

## 本地启动与验证

```bash
npm install
npm test
npm start
# 打开浏览器访问 http://127.0.0.1:3456
# 支付同步回跳结果页：http://127.0.0.1:3456/pay/return
```


---

## 支付宝 SkillPay 一键安装 Agent Skill（已正式上线）

如果你想直接在 Cursor / Claude Code / Antigravity / OpenClaw 等 AI Agent 中使用零执行 CWE-502 模型安检能力，可直接获取官方 SkillPay 买断版技能（¥4.99）：
- **模型安检官·AI模型零执行安全审计**：`https://skillpay.alipay.com/shelf/product?productId=P0806000215804787&merchantId=2088932932937573`
