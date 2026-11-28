import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../src/server.mjs';
import { amountsEqual } from '../src/db.mjs';

function makeMockAlipay({ signValid = true, queryStatus = 'TRADE_SUCCESS' } = {}) {
  const cfg = {
    configured: true,
    mode: 'sandbox',
    appId: '2026999900001234',
    sellerId: '2088102180000001',
    sellerEmail: '',
  };
  return {
    getPublicStatus: () => ({
      configured: true,
      mode: 'sandbox',
      appIdMasked: '202699***1234',
      hasNotifyUrl: false,
      reason: null,
    }),
    getConfigForAppId: (id) => (id === cfg.appId ? cfg : null),
    createPagePayForm: ({ outTradeNo, totalAmount, subject, returnUrl }) =>
      `<form name="punchout_form" method="post" action="https://openapi-sandbox.dl.alipaydev.com/gateway.do">` +
      `<input type="hidden" name="out_trade_no" value="${outTradeNo}"/>` +
      `<input type="hidden" name="total_amount" value="${totalAmount}"/>` +
      `<input type="hidden" name="subject" value="${subject}"/>` +
      `<input type="hidden" name="return_url" value="${returnUrl}"/>` +
      `</form><script>document.forms[0].submit();</script>`,
    queryTrade: async ({ outTradeNo }) => ({
      ok: true,
      businessState: queryStatus === 'TRADE_SUCCESS' ? 'PAID' : 'PENDING_PAYMENT',
      tradeStatus: queryStatus,
      tradeNo: '2026112822001400000001',
      outTradeNo,
      totalAmount: null,
    }),
    closeTrade: async ({ outTradeNo }) => ({ ok: true, outTradeNo }),
    refundTrade: async ({ refundAmount }) => ({
      ok: true,
      fundChange: 'Y',
      refundFee: refundAmount,
      tradeNo: '2026112822001400000001',
    }),
    queryRefund: async () => ({ ok: true, refundSuccess: true, refundStatus: 'REFUND_SUCCESS' }),
    verifyNotifySignature: async () => signValid,
    verifyNotifyBusinessFields: (order, params) =>
      params.app_id === cfg.appId &&
      params.out_trade_no === order.outTradeNo &&
      amountsEqual(order.totalAmount, params.total_amount) &&
      params.seller_id === cfg.sellerId,
    isPaidTradeNotification: (params) =>
      (params.trade_status === 'TRADE_SUCCESS' || params.trade_status === 'TRADE_FINISHED') &&
      !params.out_biz_no &&
      !params.gmt_refund &&
      !params.refund_fee,
  };
}

async function startTestServer(alipayMock) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'modelguard-test-'));
  const dbPath = path.join(tmpDir, 'test.sqlite');
  const { app, store } = createApp({
    dbPath,
    publicBaseUrl: 'http://127.0.0.1:3999',
    alipayServiceOverride: alipayMock,
  });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    close: async () => {
      await new Promise((r) => server.close(r));
      store.db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

test('MoonPickle engine scans all 4 CPython 3.14 demo samples accurately', async () => {
  const srv = await startTestServer(makeMockAlipay());
  try {
    const headers = { 'Content-Type': 'application/json', 'X-User-Token': 'tester_user_001' };

    const safeRes = await fetch(`${srv.baseUrl}/api/scan`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ sampleId: 'safe_lora_config' }),
    }).then((r) => r.json());
    assert.equal(safeRes.scan.verdict, 'SAFE');
    assert.equal(safeRes.scan.riskScore, 0);
    assert.equal(safeRes.scan.unlocked, false);

    const rceRes = await fetch(`${srv.baseUrl}/api/scan`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ sampleId: 'rce_os_system' }),
    }).then((r) => r.json());
    assert.equal(rceRes.scan.verdict, 'MALICIOUS');
    assert.ok(rceRes.scan.riskScore >= 80);
    assert.ok(rceRes.scan.findings.some((f) => f.ruleId === 'MPK001'));

    const stealthRes = await fetch(`${srv.baseUrl}/api/scan`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ sampleId: 'stealth_pop_backdoor' }),
    }).then((r) => r.json());
    assert.equal(stealthRes.scan.verdict, 'MALICIOUS');
    assert.ok(stealthRes.scan.findings.some((f) => f.ruleId === 'MPK004'));

    const zipRes = await fetch(`${srv.baseUrl}/api/scan`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ sampleId: 'pt_zip_shadowing' }),
    }).then((r) => r.json());
    assert.equal(zipRes.scan.verdict, 'MALICIOUS');
    assert.ok(zipRes.scan.findings.some((f) => f.ruleId === 'MPK010'));

    // SARIF download must be blocked before payment
    const sarifBlocked = await fetch(
      `${srv.baseUrl}/api/scans/${rceRes.scan.scanId}/sarif?userToken=tester_user_001`
    );
    assert.equal(sarifBlocked.status, 402);
  } finally {
    await srv.close();
  }
});

test('Alipay Vibe Pay order, return page shell, async notify idempotency, unlock & refund cap', async () => {
  const srv = await startTestServer(makeMockAlipay({ signValid: true }));
  try {
    const token = 'tester_pay_002';
    const headers = { 'Content-Type': 'application/json', 'X-User-Token': token };

    // Neutral return page shell must render HTTP 200 with no order params
    const retResp = await fetch(`${srv.baseUrl}/pay/return`);
    assert.equal(retResp.status, 200);
    const retHtml = await retResp.text();
    assert.ok(retHtml.includes('alipay.trade.query'));

    // Scan a malicious payload first
    const scanData = await fetch(`${srv.baseUrl}/api/scan`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ sampleId: 'rce_os_system' }),
    }).then((r) => r.json());
    const scanId = scanData.scan.scanId;

    // Create PACK_20 Vibe Pay order
    const payCreate = await fetch(`${srv.baseUrl}/api/pay/create`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ planCode: 'PACK_20', scanId }),
    }).then((r) => r.json());
    assert.equal(payCreate.order.status, 'PENDING_PAYMENT');
    assert.equal(payCreate.order.totalAmount, '9.90');
    assert.ok(payCreate.paymentHtml.includes('<form'));
    assert.equal(payCreate.returnUrl, 'http://127.0.0.1:3999/pay/return');

    const outTradeNo = payCreate.order.outTradeNo;

    // Mismatched amount notify must be rejected with 'fail'
    const badAmountResp = await fetch(`${srv.baseUrl}/api/pay/notify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        app_id: '2026999900001234',
        seller_id: '2088102180000001',
        out_trade_no: outTradeNo,
        trade_no: '2026112899990001',
        total_amount: '0.01',
        trade_status: 'TRADE_SUCCESS',
        notify_id: 'notify_bad_amt_1',
        sign: 'fake_sig',
      }),
    });
    assert.equal(await badAmountResp.text(), 'fail');

    // Refund-like notification (contains gmt_refund) must NOT mark order PAID
    const refundEvtResp = await fetch(`${srv.baseUrl}/api/pay/notify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        app_id: '2026999900001234',
        seller_id: '2088102180000001',
        out_trade_no: outTradeNo,
        trade_no: '2026112899990001',
        total_amount: '9.90',
        trade_status: 'TRADE_SUCCESS',
        gmt_refund: '2026-11-28 13:15:00',
        refund_fee: '9.90',
        out_biz_no: 'RF_1',
        notify_id: 'notify_refund_evt_1',
        sign: 'fake_sig',
      }),
    });
    assert.equal(await refundEvtResp.text(), 'success');
    const stillUnpaid = await fetch(`${srv.baseUrl}/api/entitlement`, {
      headers: { 'X-User-Token': token },
    }).then((r) => r.json());
    assert.equal(stillUnpaid.entitlement.creditsRemaining, 0);

    // Legitimate TRADE_SUCCESS notify -> grants 20 credits and unlocks associated scan (remaining 19)
    const goodParams = new URLSearchParams({
      app_id: '2026999900001234',
      seller_id: '2088102180000001',
      out_trade_no: outTradeNo,
      trade_no: '2026112899990001',
      total_amount: '9.90',
      trade_status: 'TRADE_SUCCESS',
      notify_id: 'notify_paid_001',
      sign: 'valid_sig',
    });
    const okResp1 = await fetch(`${srv.baseUrl}/api/pay/notify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: goodParams,
    });
    assert.equal(await okResp1.text(), 'success');

    // Duplicate replay of same notify_id MUST be idempotent (no double-crediting!)
    const okResp2 = await fetch(`${srv.baseUrl}/api/pay/notify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: goodParams,
    });
    assert.equal(await okResp2.text(), 'success');

    const entAfter = await fetch(`${srv.baseUrl}/api/entitlement`, {
      headers: { 'X-User-Token': token },
    }).then((r) => r.json());
    assert.equal(entAfter.entitlement.creditsRemaining, 19);
    assert.ok(entAfter.entitlement.unlockedScans.includes(scanId));

    // SARIF 2.1.0 export is now unlocked
    const sarifOk = await fetch(
      `${srv.baseUrl}/api/scans/${scanId}/sarif?userToken=${token}`
    );
    assert.equal(sarifOk.status, 200);
    const sarifJson = await sarifOk.json();
    assert.equal(sarifJson.version, '2.1.0');
    assert.ok(sarifJson.runs[0].results.length > 0);

    // Refund decimal cap check: over-refund must fail with 400
    const overRefund = await fetch(`${srv.baseUrl}/api/pay/refund/${outTradeNo}`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ refundAmount: '10.00' }),
    });
    assert.equal(overRefund.status, 400);

    // Partial refund 4.90 + 5.00 succeeds; extra 0.01 fails
    const rf1 = await fetch(`${srv.baseUrl}/api/pay/refund/${outTradeNo}`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ refundAmount: '4.90', outRequestNo: 'RF_PART_1' }),
    });
    assert.equal(rf1.status, 200);
    const rf2 = await fetch(`${srv.baseUrl}/api/pay/refund/${outTradeNo}`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ refundAmount: '5.00', outRequestNo: 'RF_PART_2' }),
    });
    assert.equal(rf2.status, 200);
    const rf3 = await fetch(`${srv.baseUrl}/api/pay/refund/${outTradeNo}`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ refundAmount: '0.01', outRequestNo: 'RF_PART_3' }),
    });
    assert.equal(rf3.status, 400);
  } finally {
    await srv.close();
  }
});
