import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { analyzePayloadBuffer } from './analyzer.mjs';
import { createAlipayService } from './alipay.mjs';
import {
  PLANS,
  amountToCents,
  centsToAmount,
  createStore,
  normalizeAmount,
} from './db.mjs';
import { DEMO_SAMPLES } from './samples.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');

const PORT = Number(process.env.PORT || 3456);
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || `http://${HOST}:${PORT}`).replace(/\/+$/, '');
const DB_PATH = path.resolve(PROJECT_ROOT, process.env.DB_FILE || 'data/modelguard.sqlite');

export function createApp({
  projectRoot = PROJECT_ROOT,
  dbPath = DB_PATH,
  publicBaseUrl = PUBLIC_BASE_URL,
  alipayServiceOverride = null,
} = {}) {
  const app = express();
  const store = createStore(dbPath);
  const alipay = alipayServiceOverride || createAlipayService(projectRoot);

  // IMPORTANT: Register Alipay async notify route BEFORE global JSON body parser
  // because Alipay POSTs application/x-www-form-urlencoded form parameters!
  app.post('/api/pay/notify', express.urlencoded({ extended: false }), async (req, res) => {
    const params = { ...(req.body || {}) };
    try {
      const cfg = alipay.getConfigForAppId(params.app_id);
      if (!cfg) {
        return res.type('text/plain').send('fail');
      }

      const signOk = await alipay.verifyNotifySignature(params);
      if (!signOk) {
        return res.type('text/plain').send('fail');
      }

      const order = store.findOrderByOutTradeNo(params.out_trade_no);
      if (!order || !alipay.verifyNotifyBusinessFields(order, params)) {
        return res.type('text/plain').send('fail');
      }

      const inserted = store.insertNotifyEventOnce({
        notifyId: params.notify_id,
        tradeNo: params.trade_no,
        outTradeNo: params.out_trade_no,
        tradeStatus: params.trade_status,
        rawParams: params,
      });
      if (!inserted) {
        return res.type('text/plain').send('success');
      }

      if (alipay.isPaidTradeNotification(params)) {
        store.markOrderPaidIdempotently(order.outTradeNo, params.trade_no, params.trade_status);
      } else {
        const nextStatus = params.trade_status === 'TRADE_CLOSED' ? 'CLOSED' : null;
        store.recordNonPaidEvent(order.outTradeNo, params.trade_status || 'NON_PAID', nextStatus);
      }

      return res.type('text/plain').send('success');
    } catch (err) {
      console.warn('[alipay-notify] unexpected error:', err?.message || 'unknown');
      return res.type('text/plain').send('fail');
    }
  });

  app.use(express.json({ limit: '15mb' }));
  app.use(express.static(path.join(projectRoot, 'public'), { dotfiles: 'allow' }));

  function getUserToken(req) {
    const raw = String(req.headers['x-user-token'] || req.query.userToken || '').trim();
    if (/^[a-zA-Z0-9_-]{8,64}$/.test(raw)) return raw;
    return 'guest_default_workspace';
  }

  function formatScanResponse(scan, unlocked) {
    const disasmLines = (scan.disasmText || '').split('\n');
    const previewDisasm = disasmLines.slice(0, 12).join('\n');
    const freeFindings = scan.forensics.enrichedFindings.map((f) => ({
      index: f.index,
      ruleId: f.ruleId,
      title: f.title,
      cwe: f.cwe,
      severity: f.severity,
      offset: f.offset,
      message: unlocked ? f.message : `${f.title}（解锁深度报告后查看完整攻击链与修复建议）`,
      attackChain: unlocked ? f.attackChain : null,
      remediation: unlocked ? f.remediation : null,
    }));

    return {
      scanId: scan.scanId,
      filename: scan.filename,
      byteSize: scan.byteSize,
      policy: scan.policy,
      verdict: scan.verdict,
      riskScore: scan.riskScore,
      createdAt: scan.createdAt,
      unlocked,
      summary: {
        engine: scan.forensics.engine,
        executiveSummary: scan.forensics.executiveSummary,
        findingsCount: freeFindings.length,
        disasmTotalLines: disasmLines.length,
        protocol: scan.report?.protocol ?? null,
        opcodeCount: scan.report?.opcode_count ?? scan.report?.instruction_count ?? null,
        tensors: scan.report?.tensors ?? [],
      },
      findings: freeFindings,
      disasmPreview: previewDisasm,
      fullDisasm: unlocked ? scan.disasmText : null,
      recommendations: unlocked ? scan.forensics.recommendations : [],
      rawReport: unlocked ? scan.report : null,
      sarifAvailable: unlocked,
    };
  }

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'modelguard-aipay',
      alipay: alipay.getPublicStatus(),
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/plans', (_req, res) => {
    res.json({
      plans: Object.values(PLANS),
      alipay: alipay.getPublicStatus(),
    });
  });

  app.get('/api/samples', (_req, res) => {
    res.json({
      samples: DEMO_SAMPLES.map(({ id, filename, title, tag, policy, desc }) => ({
        id,
        filename,
        title,
        tag,
        policy,
        desc,
      })),
    });
  });

  app.get('/api/entitlement', (req, res) => {
    const userToken = getUserToken(req);
    res.json({
      entitlement: store.ensureEntitlement(userToken),
      recentScans: store.listScansByUser(userToken, 12),
      recentOrders: store.listOrdersByUser(userToken, 12),
    });
  });

  app.post('/api/scan', (req, res) => {
    try {
      const userToken = getUserToken(req);
      const { sampleId, filename, policy, contentBase64 } = req.body || {};
      let buffer;
      let resolvedName = String(filename || 'model.pkl').slice(0, 160);
      let resolvedPolicy = policy || 'pytorch';

      if (sampleId) {
        const sample = DEMO_SAMPLES.find((s) => s.id === sampleId);
        if (!sample) {
          return res.status(404).json({ error: '未找到指定演示样本' });
        }
        buffer = Buffer.from(sample.hex, 'hex');
        resolvedName = sample.filename;
        resolvedPolicy = policy || sample.policy;
      } else if (typeof contentBase64 === 'string' && contentBase64.length > 0) {
        buffer = Buffer.from(contentBase64, 'base64');
      } else {
        return res.status(400).json({ error: '请上传模型文件（Base64）或选择内置演示样本' });
      }

      if (buffer.length === 0 || buffer.length > 10 * 1024 * 1024) {
        return res.status(400).json({ error: '文件大小须在 1 字节至 10MB 之间' });
      }

      const analyzed = analyzePayloadBuffer(buffer, {
        filename: resolvedName,
        policy: resolvedPolicy,
      });

      const scanId = `SCN_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
      const saved = store.saveScan({
        scanId,
        userToken,
        filename: resolvedName,
        byteSize: buffer.length,
        policy: analyzed.forensics.policy,
        verdict: analyzed.verdict,
        riskScore: analyzed.riskScore,
        report: analyzed.report,
        disasmText: analyzed.disasmText,
        forensics: analyzed.forensics,
        sarif: analyzed.sarif,
      });

      const unlocked = store.isScanUnlocked(userToken, scanId);
      return res.json({
        scan: formatScanResponse(saved, unlocked),
        entitlement: store.ensureEntitlement(userToken),
      });
    } catch (err) {
      return res.status(422).json({ error: err?.message || '扫描解析失败' });
    }
  });

  app.get('/api/scans/:scanId', (req, res) => {
    const userToken = getUserToken(req);
    const scan = store.getScan(req.params.scanId);
    if (!scan) return res.status(404).json({ error: '体检记录不存在' });
    const unlocked = store.isScanUnlocked(userToken, scan.scanId);
    return res.json({
      scan: formatScanResponse(scan, unlocked),
      entitlement: store.ensureEntitlement(userToken),
    });
  });

  app.post('/api/scans/:scanId/unlock-credit', (req, res) => {
    const userToken = getUserToken(req);
    const scan = store.getScan(req.params.scanId);
    if (!scan) return res.status(404).json({ error: '体检记录不存在' });
    const result = store.unlockScanWithCredit(userToken, scan.scanId);
    if (!result.unlocked) {
      return res.status(402).json({
        error: '可用深度审计次数不足，请先通过支付宝购买单次解锁或次数包',
        entitlement: result.entitlement,
      });
    }
    return res.json({
      usedCredit: result.usedCredit,
      scan: formatScanResponse(scan, true),
      entitlement: result.entitlement,
    });
  });

  app.get('/api/scans/:scanId/sarif', (req, res) => {
    const userToken = getUserToken(req);
    const scan = store.getScan(req.params.scanId);
    if (!scan) return res.status(404).json({ error: '体检记录不存在' });
    if (!store.isScanUnlocked(userToken, scan.scanId)) {
      return res.status(402).json({ error: '请先解锁该体检报告后再导出 SARIF 2.1.0 文件' });
    }
    res.setHeader('Content-Type', 'application/sarif+json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${scan.scanId}.sarif.json"`);
    return res.send(JSON.stringify(scan.sarif, null, 2));
  });

  /**
   * Create Alipay Vibe Pay web order (alipay.trade.page.pay)
   */
  app.post('/api/pay/create', (req, res) => {
    try {
      const userToken = getUserToken(req);
      const { planCode, scanId } = req.body || {};
      const plan = PLANS[planCode];
      if (!plan) {
        return res.status(400).json({ error: '无效的商品档位' });
      }
      if (plan.type === 'single') {
        if (!scanId || !store.getScan(scanId)) {
          return res.status(400).json({ error: '单次深度体检解锁必须关联一条有效的扫描记录' });
        }
      }

      const outTradeNo = `MG${Date.now()}${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      const order = store.createOrder({
        outTradeNo,
        userToken,
        planCode: plan.code,
        subject: plan.subject,
        totalAmount: plan.amount,
        scanId: scanId || null,
      });

      const returnUrl = `${publicBaseUrl}/pay/return`;
      const paymentHtml = alipay.createPagePayForm({
        outTradeNo: order.outTradeNo,
        totalAmount: order.totalAmount,
        subject: order.subject,
        returnUrl,
      });

      return res.json({
        order,
        paymentHtml,
        returnUrl,
        alipayMode: alipay.getPublicStatus().mode,
      });
    } catch (err) {
      const status = err?.code === 'ALIPAY_NOT_CONFIGURED' ? 503 : 500;
      return res.status(status).json({
        error: err?.message || '发起支付宝下单失败',
        code: err?.code || 'PAY_CREATE_FAILED',
      });
    }
  });

  /**
   * Active order query (alipay.trade.query) — source of truth alongside verified notify
   */
  app.get('/api/pay/query/:outTradeNo', async (req, res) => {
    const outTradeNo = String(req.params.outTradeNo || '').trim();
    const order = store.findOrderByOutTradeNo(outTradeNo);
    if (!order) {
      return res.status(404).json({ error: '未找到该商户订单' });
    }
    if (order.status === 'PAID') {
      return res.json({
        order,
        entitlement: store.ensureEntitlement(order.userToken),
        source: 'local_paid',
      });
    }

    try {
      const q = await alipay.queryTrade({ outTradeNo: order.outTradeNo, tradeNo: order.tradeNo });
      if (!q.ok) {
        return res.json({
          order,
          queryState: 'UNKNOWN',
          alipayMessage: q.subMsg || '支付宝暂未查询到该交易（如刚拉起收银台尚未扫码，属正常现象）',
          entitlement: store.ensureEntitlement(order.userToken),
        });
      }

      let updatedOrder = order;
      if (q.businessState === 'PAID') {
        if (q.totalAmount && normalizeAmount(q.totalAmount) !== order.totalAmount) {
          return res.status(409).json({
            error: '支付宝返回金额与本地订单金额不一致，已拦截权益发放',
            order,
          });
        }
        updatedOrder = store.markOrderPaidIdempotently(order.outTradeNo, q.tradeNo, q.tradeStatus);
      } else if (q.businessState === 'CLOSED') {
        updatedOrder = store.recordNonPaidEvent(order.outTradeNo, q.tradeStatus, 'CLOSED');
      } else {
        updatedOrder = store.recordNonPaidEvent(order.outTradeNo, q.tradeStatus || 'UNKNOWN', null);
      }

      return res.json({
        order: updatedOrder,
        queryState: q.businessState,
        tradeStatus: q.tradeStatus,
        entitlement: store.ensureEntitlement(order.userToken),
      });
    } catch (err) {
      return res.status(200).json({
        order,
        queryState: 'UNKNOWN',
        alipayMessage: err?.message || '查询接口暂不可用',
        entitlement: store.ensureEntitlement(order.userToken),
      });
    }
  });

  app.post('/api/pay/close/:outTradeNo', async (req, res) => {
    const order = store.findOrderByOutTradeNo(req.params.outTradeNo);
    if (!order) return res.status(404).json({ error: '订单不存在' });
    if (order.status === 'PAID') {
      return res.status(409).json({ error: '已支付订单不可关闭，请走退款接口' });
    }
    try {
      const closed = await alipay.closeTrade({ outTradeNo: order.outTradeNo, tradeNo: order.tradeNo });
      if (closed.ok) {
        const updated = store.recordNonPaidEvent(order.outTradeNo, 'TRADE_CLOSED', 'CLOSED');
        return res.json({ ok: true, order: updated });
      }
      return res.status(400).json({ ok: false, error: closed.subMsg || '关单失败', detail: closed });
    } catch (err) {
      return res.status(500).json({ error: err?.message || '关单异常' });
    }
  });

  app.post('/api/pay/refund/:outTradeNo', async (req, res) => {
    const order = store.findOrderByOutTradeNo(req.params.outTradeNo);
    if (!order) return res.status(404).json({ error: '订单不存在' });
    if (order.status !== 'PAID') {
      return res.status(409).json({ error: '仅已支付订单支持退款' });
    }
    const requestedAmount = normalizeAmount(req.body?.refundAmount ?? order.totalAmount);
    if (!requestedAmount) {
      return res.status(400).json({ error: '退款金额格式非法（须为最多两位小数的正数）' });
    }
    const outRequestNo =
      String(req.body?.outRequestNo || '').trim() ||
      `RF_${order.outTradeNo}_${crypto.randomBytes(4).toString('hex')}`;
    const existingRefund = store.findRefundByOutRequestNo(outRequestNo);
    if (!existingRefund) {
      const refundedSoFar = store.getCumulativeRefundedCents(order.outTradeNo);
      const reqCents = amountToCents(requestedAmount);
      const orderCents = amountToCents(order.totalAmount);
      if (reqCents <= 0n || refundedSoFar + reqCents > orderCents) {
        return res.status(400).json({
          error: `累计退款金额超出实付上限（实付 ¥${order.totalAmount}，已退 ¥${centsToAmount(refundedSoFar)}）`,
        });
      }
    }

    try {
      const result = await alipay.refundTrade({
        outTradeNo: order.outTradeNo,
        tradeNo: order.tradeNo,
        refundAmount: requestedAmount,
        outRequestNo,
        refundReason: String(req.body?.reason || '用户申请退款').slice(0, 120),
      });
      const status = result.ok && result.fundChange === 'Y' ? 'REFUND_SUCCESS' : result.ok ? 'PENDING' : 'FAILED';
      const refund = store.upsertRefundRecord({
        outRequestNo,
        outTradeNo: order.outTradeNo,
        tradeNo: result.tradeNo || order.tradeNo,
        refundAmount: requestedAmount,
        reason: req.body?.reason || '用户申请退款',
        status,
        fundChange: result.fundChange,
      });
      return res.json({
        ok: result.ok,
        refund,
        needsRefundQuery: result.ok && result.fundChange !== 'Y',
        detail: result,
      });
    } catch (err) {
      return res.status(500).json({ error: err?.message || '退款请求异常' });
    }
  });

  app.get('/api/pay/refund-query/:outTradeNo/:outRequestNo', async (req, res) => {
    const order = store.findOrderByOutTradeNo(req.params.outTradeNo);
    if (!order) return res.status(404).json({ error: '订单不存在' });
    try {
      const q = await alipay.queryRefund({
        outTradeNo: order.outTradeNo,
        tradeNo: order.tradeNo,
        outRequestNo: req.params.outRequestNo,
      });
      if (q.refundSuccess) {
        store.upsertRefundRecord({
          outRequestNo: req.params.outRequestNo,
          outTradeNo: order.outTradeNo,
          tradeNo: order.tradeNo,
          refundAmount: q.refundAmount || order.totalAmount,
          reason: '',
          status: 'REFUND_SUCCESS',
          fundChange: 'Y',
        });
      }
      return res.json(q);
    } catch (err) {
      return res.status(500).json({ error: err?.message || '退款查询异常' });
    }
  });

  /**
   * Synchronous Return URL (GET /pay/return) — Neutral safe shell when visited without context;
   * never trusts query params alone, always queries backend alipay.trade.query to verify payment!
   */
  app.get('/pay/return', (_req, res) => {
    res.sendFile(path.join(projectRoot, 'public', 'pay-return.html'), { dotfiles: 'allow' });
  });

  return { app, store, alipay };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const { app, alipay } = createApp();
  app.listen(PORT, HOST, () => {
    const status = alipay.getPublicStatus();
    console.log(`[ModelGuard AI] 服务已启动: ${PUBLIC_BASE_URL}`);
    console.log(`[ModelGuard AI] 支付同步回跳页: ${PUBLIC_BASE_URL}/pay/return`);
    console.log(`[ModelGuard AI] 支付宝配置状态: mode=${status.mode}, configured=${status.configured}`);
  });
}
