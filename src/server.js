import express from 'express';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { prisma } from './lib/prisma.js';
import { runSecurityScan } from './index.js';
import { normalizeUrl } from './utils/normalizeUrl.js';
import { generateScanReportPdf } from './utils/pdfGenerator.js';
import paymentRoutes from './routes/payment.routes.js';
import { maskPaidDetails } from './utils/maskResults.js';

const app = express();

// Jika nanti di-deploy di belakang reverse proxy (Render/Railway/Nginx)
app.set('trust proxy', 1);

app.use(cors());
app.use(express.json());

app.use('/api/payments', paymentRoutes);

// Rate Limiter: Maksimal 5x scan per 15 menit per IP untuk mencegah spam/penyalahgunaan
const scanLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'Terlalu banyak permintaan pemindaian. Silakan tunggu 15 menit sebelum mencoba lagi.',
  },
});

app.post('/api/scan', scanLimiter, async (req, res) => {
  const { url, consent } = req.body;

  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'Parameter "url" wajib diisi.' });
  }

  if (consent !== true) {
    return res.status(400).json({
      error: 'Anda wajib menyetujui pernyataan izin kepemilikan domain sebelum memindai.',
    });
  }

  let normalized;
  try {
    normalized = normalizeUrl(url);
  } catch {
    return res.status(400).json({ error: 'Format URL tidak valid.' });
  }

  // 1. Catat antrean scan di Neon PostgreSQL
  const scanRecord = await prisma.scan.create({
    data: {
      targetUrl: normalized.origin,
      hostname: normalized.hostname,
      status: 'PENDING',
      requesterIp: req.ip,
      userId: req.user?.id || null, // Opsional jika pakai middleware JWT
    },
  });

  try {
    // 2. Jalankan Security Scanner Engine (sudah termasuk proteksi SSRF)
    const report = await runSecurityScan(normalized.origin);

    // 3. Update hasil scan ke database
    const updated = await prisma.scan.update({
      where: { id: scanRecord.id },
      data: {
        status: 'COMPLETED',
        overallScore: report.overallScore,
        grade: report.grade,
        results: report.results,
      },
    });

    // 4. Kembalikan ringkasan skor (detail temuan terkunci sampai dibayar)
    return res.status(200).json({
      scanId: updated.id,
      target: updated.targetUrl,
      overallScore: updated.overallScore,
      grade: updated.grade,
      isUnlocked: updated.isUnlocked,
      results: updated.isUnlocked ? updated.results : maskPaidDetails(updated.results),
      scannedAt: updated.updatedAt,
    });
  } catch (err) {
    const isSsrf = err.message?.startsWith('SSRF_BLOCKED');

    await prisma.scan.update({
      where: { id: scanRecord.id },
      data: {
        status: isSsrf ? 'BLOCKED' : 'FAILED',
        errorMessage: err.message,
      },
    });

    return res.status(isSsrf ? 403 : 500).json({
      scanId: scanRecord.id,
      error: isSsrf
        ? 'Target URL diblokir oleh sistem keamanan (IP privat/tidak valid).'
        : 'Gagal menyelesaikan pemindaian. Pastikan domain dapat diakses.',
    });
  }
});

app.get('/api/scan/:id/pdf', async (req, res) => {
  const { id } = req.params;

  try {
    const scan = await prisma.scan.findUnique({ where: { id } });

    if (!scan) {
      return res.status(404).json({ error: 'Laporan scan tidak ditemukan.' });
    }

    if (scan.status !== 'COMPLETED') {
      return res.status(400).json({ error: 'Pemindaian belum selesai atau gagal.' });
    }

    // Proteksi monetisasi: hanya izinkan unduh PDF jika sudah dibayar/unlocked
    if (!scan.isUnlocked) {
      return res.status(402).json({
        error: 'Laporan lengkap masih terkunci. Silakan selesaikan pembayaran untuk mengunduh PDF.',
      });
    }

    const pdfBuffer = await generateScanReportPdf(scan);
    const safeFilename = `security-audit-${scan.hostname.replace(/[^a-z0-9.-]/gi, '_')}.pdf`;

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
    res.setHeader('Content-Length', pdfBuffer.length);

    return res.send(pdfBuffer);
  } catch (err) {
    console.error('Gagal generate PDF:', err);
    return res.status(500).json({ error: 'Terjadi kesalahan saat membuat dokumen PDF.' });
  }
});

app.get('/api/scan/:id', async (req, res) => {
  const { id } = req.params;

  if (!id || typeof id !== 'string') {
    return res.status(400).json({ error: 'ID laporan tidak valid.' });
  }

  try {
    const scan = await prisma.scan.findUnique({
      where: { id },
      select: {
        id: true,
        targetUrl: true,
        hostname: true,
        status: true,
        overallScore: true,
        grade: true,
        results: true,
        errorMessage: true,
        isUnlocked: true,
        paymentStatus: true,
        createdAt: true,
        updatedAt: true,
      },
    });

    if (!scan) {
      return res.status(404).json({ error: 'Laporan scan tidak ditemukan.' });
    }

    // Jika scan masih berjalan atau gagal/diblokir
    if (scan.status !== 'COMPLETED') {
      return res.status(200).json({
        scanId: scan.id,
        target: scan.targetUrl,
        hostname: scan.hostname,
        status: scan.status,
        errorMessage: scan.status === 'BLOCKED'
          ? 'Target URL diblokir oleh sistem keamanan.'
          : scan.errorMessage,
        scannedAt: scan.updatedAt,
      });
    }

    // Hitung ringkasan jumlah temuan agar frontend bisa menampilkan banner "X temuan terkunci"
    const allModules = Object.values(scan.results || {});
    const totalFindings = allModules.reduce(
      (sum, mod) => sum + (Array.isArray(mod?.findings) ? mod.findings.length : 0),
      0
    );

    return res.status(200).json({
      scanId: scan.id,
      target: scan.targetUrl,
      hostname: scan.hostname,
      status: scan.status,
      overallScore: scan.overallScore,
      grade: scan.grade,
      totalFindings,
      isUnlocked: scan.isUnlocked,
      paymentStatus: scan.paymentStatus,
      // Otomatis tampilkan penuh jika isUnlocked === true, selain itu masking
      results: scan.isUnlocked ? scan.results : maskPaidDetails(scan.results),
      scannedAt: scan.updatedAt,
    });
  } catch (err) {
    console.error('Gagal mengambil detail scan:', err);
    return res.status(500).json({ error: 'Terjadi kesalahan saat mengambil data laporan.' });
  }
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => {
  console.log(`Security Scanner API berjalan di port ${PORT}`);
});