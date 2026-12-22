import express from 'express';
import crypto from 'node:crypto';
import { prisma } from '../lib/prisma.js';
import { snap } from '../lib/midtrans.js';

const router = express.Router();
const AUDIT_PRICE = Number(process.env.AUDIT_REPORT_PRICE || 29000);

/**
 * 1. Endpoint Membuat Transaksi Snap Midtrans
 * Body: { scanId: string, customerName?: string, customerEmail?: string }
 */
router.post('/create', async (req, res) => {
  const { scanId, customerName, customerEmail } = req.body;

  if (!scanId) {
    return res.status(400).json({ error: 'Parameter "scanId" wajib diisi.' });
  }

  try {
    const scan = await prisma.scan.findUnique({ where: { id: scanId } });

    if (!scan) {
      return res.status(404).json({ error: 'Data scan tidak ditemukan.' });
    }

    if (scan.status !== 'COMPLETED') {
      return res.status(400).json({ error: 'Scan belum selesai diproses.' });
    }

    if (scan.isUnlocked) {
      return res.status(400).json({ error: 'Laporan ini sudah terbuka / sudah dibayar.' });
    }

    // Buat orderId unik (Midtrans maksimal 50 karakter)
    const orderId = `AUDIT-${scan.id.slice(-8)}-${Date.now()}`;

    // Simpan orderId ke database terlebih dahulu
    await prisma.scan.update({
      where: { id: scan.id },
      data: {
        orderId,
        paymentStatus: 'UNPAID',
      },
    });

    const parameter = {
      transaction_details: {
        order_id: orderId,
        gross_amount: AUDIT_PRICE,
      },
      item_details: [
        {
          id: `REPORT-${scan.id.slice(-6)}`,
          price: AUDIT_PRICE,
          quantity: 1,
          name: `Laporan Audit Keamanan - ${scan.hostname}`.slice(0, 50),
        },
      ],
      customer_details: {
        first_name: customerName || 'Pelanggan',
        email: customerEmail || 'customer@example.com',
      },
    };

    const transaction = await snap.createTransaction(parameter);

    return res.status(200).json({
      orderId,
      snapToken: transaction.token,
      redirectUrl: transaction.redirect_url,
    });
  } catch (err) {
    console.error('Gagal membuat transaksi Midtrans:', err);
    return res.status(500).json({ error: 'Gagal membuat sesi pembayaran.' });
  }
});

/**
 * 2. Endpoint Webhook (HTTP Notification) dari Midtrans
 * Daftarkan URL publik ini di Dashboard Midtrans -> Settings -> Configuration -> Payment Notification URL
 */
router.post('/webhook', async (req, res) => {
  try {
    const notification = req.body;
    const {
      order_id: orderId,
      status_code: statusCode,
      gross_amount: grossAmount,
      signature_key: signatureKey,
      transaction_status: transactionStatus,
      fraud_status: fraudStatus,
    } = notification;

    if (!orderId || !statusCode || !grossAmount || !signatureKey) {
      return res.status(400).json({ error: 'Payload notifikasi tidak lengkap.' });
    }

    // Verifikasi Signature SHA-512 (Rumus resmi Midtrans)
    const serverKey = process.env.MIDTRANS_SERVER_KEY;
    const expectedSignature = crypto
      .createHash('sha512')
      .update(`${orderId}${statusCode}${grossAmount}${serverKey}`)
      .digest('hex');

    if (signatureKey !== expectedSignature) {
      return res.status(403).json({ error: 'Invalid signature key.' });
    }

    const scan = await prisma.scan.findUnique({ where: { orderId } });
    if (!scan) {
      // Kembalikan 200 atau 404 agar tidak di-retry terus jika order bukan milik sistem ini
      return res.status(404).json({ error: 'Order tidak ditemukan.' });
    }

    // Tentukan status pembayaran berdasarkan dokumentasi Midtrans
    const isPaid =
      (transactionStatus === 'capture' && fraudStatus === 'accept') ||
      transactionStatus === 'settlement';

    const isFailedOrExpired =
      transactionStatus === 'cancel' ||
      transactionStatus === 'deny' ||
      transactionStatus === 'expire';

    if (isPaid) {
      await prisma.scan.update({
        where: { id: scan.id },
        data: {
          paymentStatus: 'PAID',
          isUnlocked: true,
        },
      });
    } else if (isFailedOrExpired) {
      await prisma.scan.update({
        where: { id: scan.id },
        data: {
          paymentStatus: 'EXPIRED',
          isUnlocked: false,
        },
      });
    }

    // Midtrans mewajibkan respons 200 OK agar berhenti mengirim retry notifikasi
    return res.status(200).json({ status: 'OK' });
  } catch (err) {
    console.error('Webhook Midtrans error:', err);
    return res.status(500).json({ error: 'Internal server error.' });
  }
});

export default router;