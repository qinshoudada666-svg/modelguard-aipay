import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

/**
 * Decimal money utilities (never use IEEE-754 floats for currency).
 */
export function normalizeAmount(value) {
  if (value === null || value === undefined) return null;
  const text = String(value).trim();
  const match = /^(\d+)(?:\.(\d{1,2}))?$/.exec(text);
  if (!match) return null;
  const yuan = BigInt(match[1]);
  const fen = (match[2] || '').padEnd(2, '0');
  return `${yuan.toString()}.${fen}`;
}

export function amountToCents(value) {
  const norm = normalizeAmount(value);
  if (norm === null) return null;
  const [yuan, fen] = norm.split('.');
  return BigInt(yuan) * 100n + BigInt(fen);
}

export function centsToAmount(cents) {
  const neg = cents < 0n;
  const abs = neg ? -cents : cents;
  const yuan = abs / 100n;
  const fen = (abs % 100n).toString().padStart(2, '0');
  return `${neg ? '-' : ''}${yuan.toString()}.${fen}`;
}

export function amountsEqual(left, right) {
  const l = amountToCents(left);
  const r = amountToCents(right);
  return l !== null && r !== null && l === r;
}

export const PLANS = Object.freeze({
  SINGLE_AUDIT: {
    code: 'SINGLE_AUDIT',
    name: '单次深度体检报告',
    subject: 'ModelGuard AI 单次模型安全深度体检与合规导出',
    amount: '1.90',
    type: 'single',
    credits: 0,
    badge: '按次解锁',
    desc: '解锁当前模型完整反汇编高亮、中文攻击链溯源报告、SARIF 2.1.0 CI 文件与打印版合规模板。',
  },
  PACK_20: {
    code: 'PACK_20',
    name: '开发者安全次数包（20次）',
    subject: 'ModelGuard AI 开发者安全体检次数包 20次',
    amount: '9.90',
    type: 'pack',
    credits: 20,
    badge: '最受欢迎 · 折合¥0.49/次',
    desc: '一次性充入 20 次深度审计额度，永不过期，适合 ComfyUI / HuggingFace / ModelScope 日常验模。',
  },
  PRO_LIFETIME: {
    code: 'PRO_LIFETIME',
    name: '专业版买断授权（无限次）',
    subject: 'ModelGuard AI 专业版无限次安全体检买断授权',
    amount: '29.90',
    type: 'lifetime',
    credits: 0,
    badge: '团队与高频用户首选',
    desc: '一次买断，本工作区永久不限次解锁全部深度学习模型体检、批量 SARIF 导出与合规审计报告。',
  },
});

export function createStore(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS scans (
      scan_id TEXT PRIMARY KEY,
      user_token TEXT NOT NULL,
      filename TEXT NOT NULL,
      byte_size INTEGER NOT NULL,
      policy TEXT NOT NULL,
      verdict TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      report_json TEXT NOT NULL,
      disasm_text TEXT NOT NULL,
      forensics_json TEXT NOT NULL,
      sarif_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS entitlements (
      user_token TEXT PRIMARY KEY,
      pro_unlimited INTEGER NOT NULL DEFAULT 0,
      credits_remaining INTEGER NOT NULL DEFAULT 0,
      unlocked_scans_json TEXT NOT NULL DEFAULT '[]',
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS orders (
      out_trade_no TEXT PRIMARY KEY,
      trade_no TEXT,
      user_token TEXT NOT NULL,
      plan_code TEXT NOT NULL,
      subject TEXT NOT NULL,
      total_amount TEXT NOT NULL,
      scan_id TEXT,
      status TEXT NOT NULL,
      entitlement_granted INTEGER NOT NULL DEFAULT 0,
      last_trade_status TEXT,
      created_at TEXT NOT NULL,
      paid_at TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS notify_events (
      notify_id TEXT PRIMARY KEY,
      trade_no TEXT,
      out_trade_no TEXT,
      trade_status TEXT,
      raw_json TEXT NOT NULL,
      received_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS refunds (
      out_request_no TEXT PRIMARY KEY,
      out_trade_no TEXT NOT NULL,
      trade_no TEXT,
      refund_amount TEXT NOT NULL,
      reason TEXT,
      status TEXT NOT NULL,
      fund_change TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  const nowIso = () => new Date().toISOString();

  function ensureEntitlement(userToken) {
    const existing = db.prepare('SELECT * FROM entitlements WHERE user_token = ?').get(userToken);
    if (existing) {
      return {
        userToken: existing.user_token,
        proUnlimited: Boolean(existing.pro_unlimited),
        creditsRemaining: Number(existing.credits_remaining),
        unlockedScans: JSON.parse(existing.unlocked_scans_json || '[]'),
        updatedAt: existing.updated_at,
      };
    }
    const ts = nowIso();
    db.prepare(
      'INSERT INTO entitlements (user_token, pro_unlimited, credits_remaining, unlocked_scans_json, updated_at) VALUES (?, 0, 0, ?, ?)'
    ).run(userToken, '[]', ts);
    return {
      userToken,
      proUnlimited: false,
      creditsRemaining: 0,
      unlockedScans: [],
      updatedAt: ts,
    };
  }

  function isScanUnlocked(userToken, scanId) {
    const ent = ensureEntitlement(userToken);
    return ent.proUnlimited || ent.unlockedScans.includes(scanId);
  }

  function unlockScanWithCredit(userToken, scanId) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const ent = ensureEntitlement(userToken);
      if (ent.proUnlimited || ent.unlockedScans.includes(scanId)) {
        db.exec('COMMIT');
        return { unlocked: true, usedCredit: false, entitlement: ent };
      }
      if (ent.creditsRemaining <= 0) {
        db.exec('ROLLBACK');
        return { unlocked: false, usedCredit: false, entitlement: ent };
      }
      const nextScans = [...ent.unlockedScans, scanId];
      const nextCredits = ent.creditsRemaining - 1;
      const ts = nowIso();
      db.prepare(
        'UPDATE entitlements SET credits_remaining = ?, unlocked_scans_json = ?, updated_at = ? WHERE user_token = ?'
      ).run(nextCredits, JSON.stringify(nextScans), ts, userToken);
      db.exec('COMMIT');
      return {
        unlocked: true,
        usedCredit: true,
        entitlement: {
          ...ent,
          creditsRemaining: nextCredits,
          unlockedScans: nextScans,
          updatedAt: ts,
        },
      };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function saveScan(record) {
    const ts = nowIso();
    db.prepare(
      `INSERT INTO scans (
        scan_id, user_token, filename, byte_size, policy, verdict, risk_score,
        report_json, disasm_text, forensics_json, sarif_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      record.scanId,
      record.userToken,
      record.filename,
      record.byteSize,
      record.policy,
      record.verdict,
      record.riskScore,
      JSON.stringify(record.report),
      record.disasmText,
      JSON.stringify(record.forensics),
      JSON.stringify(record.sarif),
      ts
    );
    return { ...record, createdAt: ts };
  }

  function getScan(scanId) {
    const row = db.prepare('SELECT * FROM scans WHERE scan_id = ?').get(scanId);
    if (!row) return null;
    return {
      scanId: row.scan_id,
      userToken: row.user_token,
      filename: row.filename,
      byteSize: Number(row.byte_size),
      policy: row.policy,
      verdict: row.verdict,
      riskScore: Number(row.risk_score),
      report: JSON.parse(row.report_json),
      disasmText: row.disasm_text,
      forensics: JSON.parse(row.forensics_json),
      sarif: JSON.parse(row.sarif_json),
      createdAt: row.created_at,
    };
  }

  function listScansByUser(userToken, limit = 20) {
    const rows = db
      .prepare(
        'SELECT scan_id, filename, byte_size, policy, verdict, risk_score, created_at FROM scans WHERE user_token = ? ORDER BY created_at DESC LIMIT ?'
      )
      .all(userToken, limit);
    return rows.map((r) => ({
      scanId: r.scan_id,
      filename: r.filename,
      byteSize: Number(r.byte_size),
      policy: r.policy,
      verdict: r.verdict,
      riskScore: Number(r.risk_score),
      createdAt: r.created_at,
    }));
  }

  function createOrder({ outTradeNo, userToken, planCode, subject, totalAmount, scanId = null }) {
    const normAmount = normalizeAmount(totalAmount);
    if (!normAmount) {
      throw new Error(`Invalid decimal order amount: ${totalAmount}`);
    }
    const ts = nowIso();
    db.prepare(
      `INSERT INTO orders (
        out_trade_no, trade_no, user_token, plan_code, subject, total_amount,
        scan_id, status, entitlement_granted, last_trade_status, created_at, paid_at, updated_at
      ) VALUES (?, NULL, ?, ?, ?, ?, ?, 'PENDING_PAYMENT', 0, 'WAIT_BUYER_PAY', ?, NULL, ?)`
    ).run(outTradeNo, userToken, planCode, subject, normAmount, scanId, ts, ts);
    return findOrderByOutTradeNo(outTradeNo);
  }

  function mapOrderRow(row) {
    if (!row) return null;
    return {
      outTradeNo: row.out_trade_no,
      tradeNo: row.trade_no,
      userToken: row.user_token,
      planCode: row.plan_code,
      subject: row.subject,
      totalAmount: row.total_amount,
      scanId: row.scan_id,
      status: row.status,
      entitlementGranted: Boolean(row.entitlement_granted),
      lastTradeStatus: row.last_trade_status,
      createdAt: row.created_at,
      paidAt: row.paid_at,
      updatedAt: row.updated_at,
    };
  }

  function findOrderByOutTradeNo(outTradeNo) {
    return mapOrderRow(db.prepare('SELECT * FROM orders WHERE out_trade_no = ?').get(outTradeNo));
  }

  function listOrdersByUser(userToken, limit = 20) {
    return db
      .prepare('SELECT * FROM orders WHERE user_token = ? ORDER BY created_at DESC LIMIT ?')
      .all(userToken, limit)
      .map(mapOrderRow);
  }

  /**
   * Idempotently marks an order PAID and atomically grants the purchased entitlement once.
   */
  function markOrderPaidIdempotently(outTradeNo, tradeNo, tradeStatus = 'TRADE_SUCCESS') {
    db.exec('BEGIN IMMEDIATE');
    try {
      const row = db.prepare('SELECT * FROM orders WHERE out_trade_no = ?').get(outTradeNo);
      if (!row) {
        db.exec('ROLLBACK');
        return null;
      }
      const ts = nowIso();
      if (row.entitlement_granted === 0) {
        const ent = ensureEntitlement(row.user_token);
        const plan = PLANS[row.plan_code];
        let nextUnlimited = ent.proUnlimited;
        let nextCredits = ent.creditsRemaining;
        let nextUnlocked = [...ent.unlockedScans];

        if (plan?.type === 'lifetime') {
          nextUnlimited = true;
        } else if (plan?.type === 'pack') {
          nextCredits += plan.credits;
          if (row.scan_id && !nextUnlocked.includes(row.scan_id) && nextCredits > 0) {
            nextCredits -= 1;
            nextUnlocked.push(row.scan_id);
          }
        } else if (plan?.type === 'single' && row.scan_id) {
          if (!nextUnlocked.includes(row.scan_id)) {
            nextUnlocked.push(row.scan_id);
          }
        }

        db.prepare(
          'UPDATE entitlements SET pro_unlimited = ?, credits_remaining = ?, unlocked_scans_json = ?, updated_at = ? WHERE user_token = ?'
        ).run(nextUnlimited ? 1 : 0, nextCredits, JSON.stringify(nextUnlocked), ts, row.user_token);
      }

      db.prepare(
        `UPDATE orders
         SET status = 'PAID',
             trade_no = COALESCE(?, trade_no),
             last_trade_status = ?,
             entitlement_granted = 1,
             paid_at = COALESCE(paid_at, ?),
             updated_at = ?
         WHERE out_trade_no = ?`
      ).run(tradeNo || null, tradeStatus, ts, ts, outTradeNo);

      db.exec('COMMIT');
      return findOrderByOutTradeNo(outTradeNo);
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function recordNonPaidEvent(outTradeNo, tradeStatus, nextStatus = null) {
    const ts = nowIso();
    if (nextStatus) {
      db.prepare(
        `UPDATE orders
         SET status = CASE WHEN status = 'PAID' THEN status ELSE ? END,
             last_trade_status = ?,
             updated_at = ?
         WHERE out_trade_no = ?`
      ).run(nextStatus, tradeStatus, ts, outTradeNo);
    } else {
      db.prepare('UPDATE orders SET last_trade_status = ?, updated_at = ? WHERE out_trade_no = ?').run(
        tradeStatus,
        ts,
        outTradeNo
      );
    }
    return findOrderByOutTradeNo(outTradeNo);
  }

  function insertNotifyEventOnce({ notifyId, tradeNo, outTradeNo, tradeStatus, rawParams }) {
    if (!notifyId) return false;
    const sanitized = { ...rawParams };
    delete sanitized.sign;
    const info = db
      .prepare(
        'INSERT OR IGNORE INTO notify_events (notify_id, trade_no, out_trade_no, trade_status, raw_json, received_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(notifyId, tradeNo || null, outTradeNo || null, tradeStatus || null, JSON.stringify(sanitized), nowIso());
    return info.changes > 0;
  }

  function getCumulativeRefundedCents(outTradeNo) {
    const rows = db
      .prepare("SELECT refund_amount FROM refunds WHERE out_trade_no = ? AND status IN ('PENDING', 'REFUND_SUCCESS')")
      .all(outTradeNo);
    return rows.reduce((sum, r) => sum + (amountToCents(r.refund_amount) ?? 0n), 0n);
  }

  function findRefundByOutRequestNo(outRequestNo) {
    const r = db.prepare('SELECT * FROM refunds WHERE out_request_no = ?').get(outRequestNo);
    if (!r) return null;
    return {
      outRequestNo: r.out_request_no,
      outTradeNo: r.out_trade_no,
      tradeNo: r.trade_no,
      refundAmount: r.refund_amount,
      reason: r.reason,
      status: r.status,
      fundChange: r.fund_change,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    };
  }

  function upsertRefundRecord({ outRequestNo, outTradeNo, tradeNo, refundAmount, reason, status, fundChange }) {
    const norm = normalizeAmount(refundAmount);
    const ts = nowIso();
    db.prepare(
      `INSERT INTO refunds (out_request_no, out_trade_no, trade_no, refund_amount, reason, status, fund_change, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(out_request_no) DO UPDATE SET
         trade_no = COALESCE(excluded.trade_no, refunds.trade_no),
         status = excluded.status,
         fund_change = COALESCE(excluded.fund_change, refunds.fund_change),
         updated_at = excluded.updated_at`
    ).run(outRequestNo, outTradeNo, tradeNo || null, norm, reason || '', status, fundChange || null, ts, ts);
    return findRefundByOutRequestNo(outRequestNo);
  }

  return {
    db,
    ensureEntitlement,
    isScanUnlocked,
    unlockScanWithCredit,
    saveScan,
    getScan,
    listScansByUser,
    createOrder,
    findOrderByOutTradeNo,
    listOrdersByUser,
    markOrderPaidIdempotently,
    recordNonPaidEvent,
    insertNotifyEventOnce,
    getCumulativeRefundedCents,
    findRefundByOutRequestNo,
    upsertRefundRecord,
  };
}
