import fs from 'node:fs';
import path from 'node:path';
import { AlipaySdk } from 'alipay-sdk';
import { amountsEqual } from './db.mjs';

const SANDBOX_GATEWAY = 'https://openapi-sandbox.dl.alipaydev.com/gateway.do';
const PROD_GATEWAY = 'https://openapi.alipay.com/gateway.do';

/**
 * Loads Alipay Vibe Pay (AI Web App Payment) configuration with strict isolation
 * between sandbox (.alipay-sandbox.json) and explicit production env vars.
 */
export function loadAlipayConfig(projectRoot) {
  const explicitMode = (process.env.ALIPAY_MODE || '').trim().toLowerCase();
  const sandboxPath = path.resolve(projectRoot, '.alipay-sandbox.json');

  if (explicitMode === 'production') {
    const appId = (process.env.ALIPAY_APP_ID || '').trim();
    const privateKey = (process.env.ALIPAY_PRIVATE_KEY || '').trim();
    const alipayPublicKey = (process.env.ALIPAY_PUBLIC_KEY || '').trim();
    const sellerId = (process.env.ALIPAY_SELLER_ID || '').trim();
    const sellerEmail = (process.env.ALIPAY_SELLER_EMAIL || '').trim();
    const gateway = (process.env.ALIPAY_GATEWAY || PROD_GATEWAY).trim();

    if (!appId || !privateKey || !alipayPublicKey || (!sellerId && !sellerEmail)) {
      return {
        configured: false,
        mode: 'production',
        reason: '缺少生产环境变量（ALIPAY_APP_ID / ALIPAY_PRIVATE_KEY / ALIPAY_PUBLIC_KEY / ALIPAY_SELLER_ID）',
      };
    }

    return {
      configured: true,
      mode: 'production',
      appId,
      privateKey,
      alipayPublicKey,
      sellerId,
      sellerEmail,
      gateway,
      notifyUrl: (process.env.ALIPAY_NOTIFY_URL || '').trim(),
      signType: 'RSA2',
    };
  }

  if (fs.existsSync(sandboxPath)) {
    const raw = JSON.parse(fs.readFileSync(sandboxPath, 'utf8'));
    const appEntry = Array.isArray(raw.appIds) ? raw.appIds[0] : null;
    const appId = appEntry?.appId?.trim() || '';
    const privateKey = (appEntry?.appPrivatePkcsKey || appEntry?.appPrivateKey || '').trim();
    const alipayPublicKey = (appEntry?.alipayPublicKey || '').trim();
    const sellerId = (raw?.sandboxAccounts?.partner?.userId || '').trim();

    if (!appId || !privateKey || !alipayPublicKey || !sellerId) {
      return {
        configured: false,
        mode: 'sandbox',
        reason: '.alipay-sandbox.json 缺少必需字段（appId / appPrivatePkcsKey / alipayPublicKey / partner.userId）',
      };
    }

    return {
      configured: true,
      mode: 'sandbox',
      appId,
      privateKey,
      alipayPublicKey,
      sellerId,
      sellerEmail: '',
      gateway: SANDBOX_GATEWAY,
      notifyUrl: (process.env.ALIPAY_NOTIFY_URL || '').trim(),
      signType: 'RSA2',
      sandboxBuyerHint: raw?.sandboxAccounts?.user?.email
        ? `${raw.sandboxAccounts.user.email.slice(0, 4)}***`
        : '已配置沙箱买家',
    };
  }

  return {
    configured: false,
    mode: 'unconfigured',
    reason: '尚未配置 .alipay-sandbox.json（沙箱）或 ALIPAY_MODE=production 环境变量（生产）',
  };
}

export function createAlipayService(projectRoot) {
  const config = loadAlipayConfig(projectRoot);
  let sdk = null;

  if (config.configured) {
    sdk = new AlipaySdk({
      appId: config.appId,
      privateKey: config.privateKey,
      alipayPublicKey: config.alipayPublicKey,
      gateway: config.gateway,
      signType: config.signType || 'RSA2',
      timeout: 30000,
    });
  }

  function assertConfigured() {
    if (!config.configured || !sdk) {
      const err = new Error(config.reason || '支付宝配置未就绪');
      err.code = 'ALIPAY_NOT_CONFIGURED';
      throw err;
    }
  }

  /**
   * AI Web App Payment (Vibe Pay · 基础收款): alipay.trade.page.pay via POST pageExec
   */
  function createPagePayForm({ outTradeNo, totalAmount, subject, returnUrl }) {
    assertConfigured();
    const requestOptions = {
      returnUrl,
      bizContent: {
        out_trade_no: outTradeNo,
        total_amount: totalAmount,
        subject,
        product_code: 'FAST_INSTANT_TRADE_PAY',
      },
    };
    // Only attach notifyUrl if a real public HTTP/HTTPS address is configured
    if (config.notifyUrl && /^https?:\/\//i.test(config.notifyUrl)) {
      requestOptions.notifyUrl = config.notifyUrl;
    }
    return sdk.pageExec('alipay.trade.page.pay', 'POST', requestOptions);
  }

  /**
   * Active trade query (alipay.trade.query) with explicit business state mapping
   */
  async function queryTrade({ outTradeNo, tradeNo }) {
    assertConfigured();
    const bizContent = tradeNo ? { trade_no: tradeNo } : { out_trade_no: outTradeNo };
    const result = await sdk.exec('alipay.trade.query', { bizContent });
    const data = result?.alipay_trade_query_response || result || {};

    if (String(data.code) !== '10000') {
      return {
        ok: false,
        businessState: 'UNKNOWN',
        tradeStatus: data.trade_status || null,
        code: data.code,
        subCode: data.sub_code,
        subMsg: data.sub_msg || data.msg || '查询失败',
      };
    }

    const tradeStatus = data.trade_status || data.tradeStatus || '';
    const stateMap = {
      TRADE_SUCCESS: 'PAID',
      TRADE_FINISHED: 'PAID',
      WAIT_BUYER_PAY: 'PENDING_PAYMENT',
      TRADE_CLOSED: 'CLOSED',
    };

    return {
      ok: true,
      businessState: stateMap[tradeStatus] || 'UNKNOWN',
      tradeStatus,
      tradeNo: data.trade_no || data.tradeNo || null,
      outTradeNo: data.out_trade_no || data.outTradeNo || outTradeNo,
      totalAmount: data.total_amount || data.totalAmount || null,
      buyerPayAmount: data.buyer_pay_amount || data.buyerPayAmount || null,
    };
  }

  async function closeTrade({ outTradeNo, tradeNo }) {
    assertConfigured();
    const bizContent = tradeNo ? { trade_no: tradeNo } : { out_trade_no: outTradeNo };
    const result = await sdk.exec('alipay.trade.close', { bizContent });
    const data = result?.alipay_trade_close_response || result || {};
    return {
      ok: String(data.code) === '10000',
      code: data.code,
      subCode: data.sub_code,
      subMsg: data.sub_msg || data.msg,
      tradeNo: data.trade_no || data.tradeNo || null,
      outTradeNo: data.out_trade_no || data.outTradeNo || outTradeNo,
    };
  }

  async function refundTrade({ outTradeNo, tradeNo, refundAmount, outRequestNo, refundReason }) {
    assertConfigured();
    const bizContent = {
      refund_amount: refundAmount,
      out_request_no: outRequestNo,
      ...(tradeNo ? { trade_no: tradeNo } : { out_trade_no: outTradeNo }),
      ...(refundReason ? { refund_reason: refundReason } : {}),
    };
    const result = await sdk.exec('alipay.trade.refund', { bizContent });
    const data = result?.alipay_trade_refund_response || result || {};
    return {
      ok: String(data.code) === '10000',
      code: data.code,
      subCode: data.sub_code,
      subMsg: data.sub_msg || data.msg,
      fundChange: data.fund_change || data.fundChange || null,
      refundFee: data.refund_fee || data.refundFee || null,
      tradeNo: data.trade_no || data.tradeNo || null,
    };
  }

  async function queryRefund({ outTradeNo, tradeNo, outRequestNo }) {
    assertConfigured();
    const bizContent = {
      out_request_no: outRequestNo,
      ...(tradeNo ? { trade_no: tradeNo } : { out_trade_no: outTradeNo }),
    };
    const result = await sdk.exec('alipay.trade.fastpay.refund.query', { bizContent });
    const data = result?.alipay_trade_fastpay_refund_query_response || result || {};
    const refundStatus = data.refund_status || data.refundStatus || null;
    return {
      ok: String(data.code) === '10000',
      refundSuccess: refundStatus === 'REFUND_SUCCESS',
      refundStatus,
      refundAmount: data.refund_amount || data.refundAmount || null,
      code: data.code,
      subCode: data.sub_code,
      subMsg: data.sub_msg || data.msg,
    };
  }

  async function verifyNotifySignature(params) {
    assertConfigured();
    if (typeof sdk.checkNotifySignV2 === 'function') {
      return Boolean(await Promise.resolve(sdk.checkNotifySignV2(params)));
    }
    if (typeof sdk.checkNotifySign === 'function') {
      return Boolean(await Promise.resolve(sdk.checkNotifySign(params)));
    }
    throw new Error('当前 alipay-sdk 未暴露验签方法');
  }

  function verifyNotifyBusinessFields(order, params) {
    if (!order || !config.configured) return false;
    const appOk = params.app_id === config.appId;
    const tradeNoOk = params.out_trade_no === order.outTradeNo;
    const amountOk = amountsEqual(order.totalAmount, params.total_amount);
    const sellerOk = Boolean(
      (config.sellerId && params.seller_id === config.sellerId) ||
        (config.sellerEmail && params.seller_email === config.sellerEmail)
    );
    return appOk && tradeNoOk && amountOk && sellerOk;
  }

  function isPaidTradeNotification(params) {
    const paid = params.trade_status === 'TRADE_SUCCESS' || params.trade_status === 'TRADE_FINISHED';
    // Strictly exclude refund / close / split events
    return paid && !params.out_biz_no && !params.gmt_refund && !params.refund_fee;
  }

  return {
    getPublicStatus() {
      return {
        configured: config.configured,
        mode: config.mode,
        appIdMasked: config.appId ? `${config.appId.slice(0, 6)}***${config.appId.slice(-4)}` : null,
        hasNotifyUrl: Boolean(config.notifyUrl),
        reason: config.configured ? null : config.reason,
      };
    },
    getConfigForAppId(appId) {
      if (!config.configured || !appId || appId !== config.appId) return null;
      return config;
    },
    createPagePayForm,
    queryTrade,
    closeTrade,
    refundTrade,
    queryRefund,
    verifyNotifySignature,
    verifyNotifyBusinessFields,
    isPaidTradeNotification,
  };
}
