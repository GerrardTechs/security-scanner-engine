import PDFDocument from 'pdfkit';

const GRADE_COLORS = {
  A: '#22C55E', // Hijau
  B: '#84CC16', // Hijau limau
  C: '#EAB308', // Kuning
  D: '#F97316', // Oranye
  F: '#DC2626', // Merah
};

const SEVERITY_COLORS = {
  critical: '#DC2626',
  high: '#EF4444',
  medium: '#F59E0B',
  low: '#22C55E',
  info: '#3B82F6',
};

function scoreToGrade(score = 0) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function scoreToLabel(score = 0) {
  if (score >= 90) return 'Excellent';
  if (score >= 75) return 'Good';
  if (score >= 60) return 'Fair';
  if (score >= 40) return 'Poor';
  return 'Very Poor';
}

/**
 * Penjelasan bahasa awam mengapa temuan ini berbahaya bagi bisnis/pengguna
 */
function getRiskReason(finding) {
  if (finding.risk) return finding.risk;

  const text = `${finding.type || ''} ${finding.title || ''}`.toLowerCase();

  if (text.includes('hsts') || text.includes('strict-transport')) {
    return 'Pengunjung bisa dialihkan ke koneksi HTTP tidak terenkripsi sehingga data login atau formulir rawan disadap di Wi-Fi publik.';
  }
  if (text.includes('csp') || text.includes('content-security-policy')) {
    return 'Website lebih rentan disusupi skrip asing (iklan judi, pop-up penipuan, atau pencuri data form) jika ada celah XSS.';
  }
  if (text.includes('x-frame') || text.includes('clickjack')) {
    return 'Halaman website bisa diselipkan di dalam situs penipu (Clickjacking) untuk menipu pengunjung agar mengklik tombol palsu.';
  }
  if (text.includes('nosniff') || text.includes('content-type-options')) {
    return 'Browser bisa keliru mengeksekusi file gambar/dokumen sebagai kode skrip berbahaya di perangkat pengunjung.';
  }
  if (text.includes('referrer')) {
    return 'Alamat halaman internal atau parameter sensitif bisa ikut terbaca oleh situs luar saat pengunjung mengklik tautan keluar.';
  }
  if (text.includes('permissions-policy')) {
    return 'Akses fitur sensitif browser (kamera, mikrofon, lokasi) tidak dibatasi secara tegas terhadap skrip pihak ketiga.';
  }
  if (text.includes('spf')) {
    return 'Penipu bisa mengirim email phishing mengatasnamakan domain Anda, dan email resmi bisnis lebih mudah masuk folder Spam.';
  }
  if (text.includes('dmarc')) {
    return 'Email palsu yang mencatut domain Anda tidak akan otomatis ditolak atau dikarantina oleh Gmail/Outlook penerima.';
  }
  if (text.includes('ssl') || text.includes('tls') || text.includes('cert')) {
    return 'Browser bisa memunculkan peringatan merah "Situs Tidak Aman" yang menurunkan kepercayaan pelanggan serta membuat trafik rentan disadap.';
  }
  if (text.includes('robots.txt')) {
    return 'Daftar folder di robots.txt dapat dibaca publik dan kerap dimanfaatkan penyerang untuk memetakan halaman admin atau direktori sensitif.';
  }
  if (text.includes('env') || text.includes('git') || text.includes('exposed') || text.includes('backup')) {
    return 'File rahasia server (password database, API key, atau kode sumber) berisiko diunduh bebas dan dipakai untuk mengambil alih sistem.';
  }
  if (text.includes('cors')) {
    return 'Situs lain milik penyerang berpotensi membaca data sensitif atau mengambil alih sesi pengguna yang sedang login di website Anda.';
  }
  if (text.includes('cookie')) {
    return 'Cookie sesi login lebih mudah dicuri melalui serangan skrip (XSS), CSRF, atau penyadapan jaringan tidak terenkripsi.';
  }
  if (text.includes('hardcoded_secret') || text.includes('api key') || text.includes('secret') || text.includes('private key')) {
    return 'Kunci rahasia yang terekspos di kode publik bisa dicuri untuk mengakses layanan cloud, database, atau menimbulkan lonjakan tagihan.';
  }
  if (text.includes('html_sensitive_comment') || text.includes('komentar html')) {
    return 'Catatan developer yang tertinggal di HTML dapat dibaca siapa saja dan memberi petunjuk tentang celah atau struktur internal sistem.';
  }
  if (text.includes('csrf')) {
    return 'Pengguna yang sedang login berpotensi dipaksa mengirim aksi/formulir tanpa sadar saat membuka tautan jebakan di tab lain.';
  }
  if (text.includes('x-powered-by') || text.includes('server') || text.includes('generator') || text.includes('disclosure')) {
    return 'Membocorkan versi teknologi server/CMS memudahkan penyerang mencocokkannya dengan daftar celah keamanan (CVE) yang sudah diketahui.';
  }
  if (text.includes('mixed content') || text.includes('mixed_content') || text.includes('insecure_form')) {
    return 'Data atau aset tetap dikirim lewat jalur HTTP tanpa enkripsi sehingga bisa diintip atau dimodifikasi di tengah jalan.';
  }
  if (text.includes('sri') || text.includes('subresource')) {
    return 'Jika server CDN pihak ketiga diretas, skrip berbahaya dapat ikut berjalan otomatis di website Anda tanpa verifikasi integritas.';
  }

  return 'Celah konfigurasi ini memperluas permukaan serangan dan dapat dimanfaatkan pihak tidak bertanggung jawab jika dibiarkan.';
}

function drawGradeBadge(doc, grade, x, y, size = 36, fontSize = 18) {
  const color = GRADE_COLORS[grade] || '#64748B';
  doc.save();
  doc.roundedRect(x, y, size, size, 5).fill(color);
  doc
    .fillColor('#FFFFFF')
    .font('Helvetica-Bold')
    .fontSize(fontSize)
    .text(grade, x, y + size * 0.24, { width: size, align: 'center' });
  doc.restore();
}

function drawHorizontalBar(doc, label, valuePercent, x, y, width = 180) {
  const clamped = Math.max(0, Math.min(100, valuePercent));
  const color = clamped >= 80 ? '#22C55E' : clamped >= 50 ? '#EAB308' : '#DC2626';

  doc.fillColor('#475569').font('Helvetica').fontSize(8.5).text(label, x, y);
  const barY = y + 12;
  doc.roundedRect(x, barY, width, 10, 3).fill('#E2E8F0');
  if (clamped > 0) {
    doc.roundedRect(x, barY, (width * clamped) / 100, 10, 3).fill(color);
  }
  doc
    .fillColor('#0F172A')
    .font('Helvetica-Bold')
    .fontSize(8.5)
    .text(`${clamped}%`, x + width + 8, barY + 1);
}

function drawModuleBarChart(doc, modules, x, y, chartWidth = 260, chartHeight = 88) {
  const barWidth = modules.length >= 5 ? 30 : 34;
  const gap = (chartWidth - barWidth * modules.length) / (modules.length + 1);
  const baselineY = y + chartHeight;

  doc.moveTo(x, baselineY).lineTo(x + chartWidth, baselineY).strokeColor('#CBD5E1').lineWidth(1).stroke();

  modules.forEach((mod, i) => {
    const bx = x + gap + i * (barWidth + gap);
    const barH = Math.max(4, (mod.score / 100) * (chartHeight - 18));
    const by = baselineY - barH;
    const color = GRADE_COLORS[scoreToGrade(mod.score)] || '#3B82F6';

    doc.roundedRect(bx, by, barWidth, barH, 3).fill(color);
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(8).text(`${mod.score}`, bx, by - 11, {
      width: barWidth,
      align: 'center',
    });
    doc.fillColor('#64748B').font('Helvetica').fontSize(7.2).text(mod.shortLabel, bx - 7, baselineY + 4, {
      width: barWidth + 14,
      align: 'center',
    });
  });
}

function drawTableHeader(doc, y) {
  doc.rect(45, y, 505, 22).fill('#F1F5F9');
  doc.fillColor('#334155').font('Helvetica-Bold').fontSize(8.5);
  doc.text('Finding, Evidence & Risk Impact', 52, y + 7, { width: 223 });
  doc.text('Severity', 280, y + 7, { width: 65, align: 'center' });
  doc.text('Module', 350, y + 7, { width: 65, align: 'center' });
  doc.text('Action', 422, y + 7, { width: 123 });
  return y + 28;
}

function drawFooter(doc, hostname, pageNum, totalPages) {
  const footerY = doc.page.height - 42;
  doc.moveTo(45, footerY - 8).lineTo(550, footerY - 8).strokeColor('#CBD5E1').lineWidth(0.7).stroke();
  doc
    .fillColor('#64748B')
    .font('Helvetica')
    .fontSize(7.5)
    .text(
      `Laporan ini dibuat otomatis untuk ${hostname}. Bukan pengganti penetration testing manual menyeluruh.`,
      45,
      footerY,
      { width: 410, align: 'center' }
    );
  doc
    .fillColor('#0F172A')
    .font('Helvetica-Bold')
    .fontSize(8)
    .text(`Page ${pageNum} of ${totalPages}`, 465, footerY, { width: 85, align: 'right' });
}

export function generateScanReportPdf(scan) {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({
        size: 'A4',
        margin: 45,
        bufferPages: true,
        info: {
          Title: `Security Audit Report - ${scan.hostname || scan.targetUrl}`,
          Author: 'SafeScan Security',
        },
      });

      const chunks = [];
      doc.on('data', (chunk) => chunks.push(chunk));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', (err) => reject(err));

      const results = scan.results || {};
      const modules = [
        {
          key: 'headers',
          label: 'HTTP Security Headers',
          shortLabel: 'Headers',
          score: results.headers?.score ?? 0,
          findings: results.headers?.findings || [],
        },
        {
          key: 'ssl',
          label: 'SSL / TLS Configuration',
          shortLabel: 'SSL/TLS',
          score: results.ssl?.score ?? 0,
          findings: results.ssl?.findings || [],
        },
        {
          key: 'dns',
          label: 'DNS Email Security (SPF/DMARC)',
          shortLabel: 'DNS',
          score: results.dns?.score ?? 0,
          findings: results.dns?.findings || [],
        },
        {
          key: 'exposedFiles',
          label: 'Exposed Sensitive Files',
          shortLabel: 'Files',
          score: results.exposedFiles?.score ?? 0,
          findings: results.exposedFiles?.findings || [],
        },
        ...(results.webHygiene
          ? [
              {
                key: 'webHygiene',
                label: 'Web Hygiene & Passive Audit',
                shortLabel: 'Hygiene',
                score: results.webHygiene?.score ?? 0,
                findings: results.webHygiene?.findings || [],
              },
            ]
          : []),
      ];

      const allFindings = [];
      modules.forEach((m) => {
        m.findings.forEach((f) => allFindings.push({ ...f, moduleName: m.shortLabel }));
      });

      const criticalHighCount = allFindings.filter((f) =>
        ['critical', 'high'].includes((f.severity || '').toLowerCase())
      ).length;
      const mediumCount = allFindings.filter((f) => (f.severity || '').toLowerCase() === 'medium').length;
      const lowInfoCount = allFindings.length - criticalHighCount - mediumCount;

      const overallScore = scan.overallScore ?? 0;
      const overallGrade = scan.grade || scoreToGrade(overallScore);
      const formattedDate = new Date(scan.updatedAt || scan.scannedAt || Date.now()).toLocaleString('id-ID', {
        dateStyle: 'long',
        timeStyle: 'short',
      });

      // =========================================================
      // HALAMAN 1: EXECUTIVE SUMMARY
      // =========================================================
      doc
        .fillColor('#DC2626')
        .font('Helvetica-Bold')
        .fontSize(22)
        .text('Safe', 45, 42, { continued: true })
        .fillColor('#334155')
        .font('Helvetica')
        .text('Scan');

      doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(17).text('Security Assessment Report', 45, 78);

      doc
        .fillColor('#475569')
        .font('Helvetica')
        .fontSize(9.5)
        .text(`Report generated: ${formattedDate}`, 45, 102)
        .text(`Target Domain: ${scan.targetUrl}`, 45, 116);

      doc.fillColor('#334155').font('Helvetica-Bold').fontSize(10).text('Your security score is', 45, 150);
      drawGradeBadge(doc, overallGrade, 45, 168, 48, 26);

      doc
        .fillColor('#0F172A')
        .font('Helvetica-Bold')
        .fontSize(34)
        .text(`${overallScore}`, 106, 174, { continued: true })
        .fillColor('#64748B')
        .fontSize(16)
        .font('Helvetica')
        .text(' / 100');

      const bannerColor = GRADE_COLORS[overallGrade] || '#DC2626';
      doc.roundedRect(45, 228, 175, 24, 3).fill(bannerColor);
      doc
        .fillColor('#FFFFFF')
        .font('Helvetica-Bold')
        .fontSize(10)
        .text(scoreToLabel(overallScore), 45, 235, { width: 175, align: 'center' });

      doc.fillColor('#334155').font('Helvetica-Bold').fontSize(10).text('Score Breakdown by Module', 290, 150);
      drawModuleBarChart(doc, modules, 285, 165, 265, 88);

      const stripY = 286;
      doc.rect(45, stripY, 505, 20).fill('#E2E8F0');
      doc.rect(45, stripY + 20, 505, 26).strokeColor('#CBD5E1').lineWidth(0.8).stroke();

      const cols = [
        { label: 'TOTAL TEMUAN', val: `${allFindings.length}`, color: '#0F172A' },
        { label: 'CRITICAL / HIGH', val: `${criticalHighCount}`, color: '#DC2626' },
        { label: 'MEDIUM RISK', val: `${mediumCount}`, color: '#D97706' },
        { label: 'LOW / INFO', val: `${lowInfoCount}`, color: '#16A34A' },
      ];
      const colW = 505 / cols.length;
      cols.forEach((c, idx) => {
        const cx = 45 + idx * colW;
        doc
          .fillColor('#334155')
          .font('Helvetica-Bold')
          .fontSize(7.5)
          .text(c.label, cx, stripY + 6, { width: colW, align: 'center' });
        doc
          .fillColor(c.color)
          .font('Helvetica-Bold')
          .fontSize(11)
          .text(c.val, cx, stripY + 27, { width: colW, align: 'center' });
      });

      let currentY = 354;
      doc.fillColor('#64748B').font('Helvetica-Bold').fontSize(9.5).text('SECURITY MODULES OVERVIEW', 45, currentY);
      currentY += 16;

      const rowStep = modules.length >= 5 ? 45 : 50;
      modules.forEach((mod) => {
        const modGrade = scoreToGrade(mod.score);
        drawGradeBadge(doc, modGrade, 45, currentY, 32, 16);

        doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(10.5).text(mod.label, 88, currentY + 1);
        doc
          .fillColor('#64748B')
          .font('Helvetica')
          .fontSize(8.5)
          .text(`${mod.score}/100  •  ${mod.findings.length} temuan`, 88, currentY + 16);

        drawHorizontalBar(doc, 'Health Index', mod.score, 320, currentY + 3, 190);
        currentY += rowStep;
      });

      currentY += 8;
      doc.roundedRect(45, currentY, 505, 58, 5).fillAndStroke('#F8FAFC', '#E2E8F0');
      doc.fillColor('#334155').font('Helvetica-Bold').fontSize(9).text('Ringkasan Eksekutif', 58, currentY + 10);
      doc
        .fillColor('#475569')
        .font('Helvetica')
        .fontSize(8.2)
        .text(
          `Pemindaian konfigurasi pasif terhadap ${scan.hostname || scan.targetUrl} menemukan ${allFindings.length} item yang perlu ditinjau (${criticalHighCount} prioritas tinggi/kritis). Untuk celah lanjutan seperti SQL Injection, IDOR, dan Business Logic, disarankan pengujian penetrasi (pentest) manual.`,
          58,
          currentY + 24,
          { width: 478 }
        );

      // =========================================================
      // HALAMAN 2+: TABEL TEMUAN + ALASAN BAHAYA + REMEDIATION
      // =========================================================
      doc.addPage();

      doc
        .fillColor('#DC2626')
        .font('Helvetica-Bold')
        .fontSize(16)
        .text('Safe', 45, 40, { continued: true })
        .fillColor('#334155')
        .font('Helvetica')
        .text('Scan');

      doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(14).text('Findings Summary & Remediation', 45, 68);
      doc.moveTo(45, 88).lineTo(550, 88).strokeColor('#E2E8F0').lineWidth(1).stroke();

      let ty = drawTableHeader(doc, 102);

      if (allFindings.length === 0) {
        doc
          .fillColor('#16A34A')
          .font('Helvetica-Bold')
          .fontSize(10.5)
          .text('Semua pemeriksaan dasar aman. Tidak ditemukan celah konfigurasi.', 52, ty + 10);
        ty += 35;
      } else {
        allFindings.forEach((f) => {
          const sev = (f.severity || 'info').toLowerCase();
          const dotColor = SEVERITY_COLORS[sev] || '#3B82F6';
          const recText = f.recommendation || 'Tinjau konfigurasi server.';
          const riskText = getRiskReason(f);

          const rawEv = f.evidence || f.path ? `${f.evidence || f.path}`.replace(/\s+/g, ' ').trim() : '';
          const evidenceText = rawEv.length > 90 ? `${rawEv.slice(0, 87)}...` : rawEv;

          // Ukur tinggi setiap blok dengan font & fontSize yang tepat
          doc.font('Helvetica-Bold').fontSize(8.5);
          const titleH = doc.heightOfString(f.title, { width: 223 });

          let evH = 0;
          if (evidenceText) {
            doc.font('Courier').fontSize(7);
            evH = doc.heightOfString(evidenceText, { width: 223 });
          }

          // Gunakan Helvetica-Bold saat mengukur riskH sebagai batas aman agar tidak pernah meluber
          doc.font('Helvetica-Bold').fontSize(7.5);
          const riskH = doc.heightOfString(`Mengapa berbahaya: ${riskText}`, { width: 223 });

          doc.font('Helvetica').fontSize(7.5);
          const recH = doc.heightOfString(recText, { width: 123 });

          const leftColH = titleH + (evidenceText ? 3 + evH : 0) + 4 + riskH;
          const rowH = Math.max(36, Math.max(leftColH, recH) + 16);

          if (ty + rowH > doc.page.height - 68) {
            doc.addPage();
            ty = drawTableHeader(doc, 48);
          }

          const topY = ty + 4;
          let cursorY = topY;

          // 1. Judul temuan
          doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(8.5).text(f.title, 52, cursorY, { width: 223 });
          cursorY += titleH;

          // 2. Evidence singkat
          if (evidenceText) {
            cursorY += 3;
            doc.fillColor('#64748B').font('Courier').fontSize(7).text(evidenceText, 52, cursorY, { width: 223 });
            cursorY += evH;
          }

          // 3. Alasan kenapa berbahaya
          cursorY += 4;
          doc
            .fillColor('#B45309')
            .font('Helvetica-Bold')
            .fontSize(7.5)
            .text('Mengapa berbahaya: ', 52, cursorY, { width: 223, continued: true })
            .fillColor('#78350F')
            .font('Helvetica')
            .text(riskText);

          // 4. Severity (Status Dot)
          doc.circle(312.5, topY + 6, 4.5).fill(dotColor);
          doc.fillColor('#334155').font('Helvetica').fontSize(7).text(sev.toUpperCase(), 280, topY + 14, {
            width: 65,
            align: 'center',
          });

          // 5. Modul
          doc.fillColor('#475569').font('Helvetica').fontSize(8).text(f.moduleName, 350, topY + 4, {
            width: 65,
            align: 'center',
          });

          // 6. Rekomendasi
          doc.fillColor('#334155').font('Helvetica').fontSize(7.5).text(recText, 422, topY, { width: 123 });

          ty += rowH;
          doc.moveTo(45, ty).lineTo(550, ty).strokeColor('#E2E8F0').lineWidth(0.6).stroke();
          ty += 6;
        });
      }

      // Legend di bawah tabel
      ty += 12;
      if (ty > doc.page.height - 75) {
        doc.addPage();
        ty = 55;
      }

      const legends = [
        { label: 'Critical / High Threat', color: '#DC2626' },
        { label: 'Medium Threat', color: '#F59E0B' },
        { label: 'Low / Info', color: '#22C55E' },
      ];
      let lx = 60;
      legends.forEach((lg) => {
        doc.circle(lx, ty + 4, 4.5).fill(lg.color);
        doc.fillColor('#475569').font('Helvetica').fontSize(8).text(`- ${lg.label}`, lx + 9, ty);
        lx += 155;
      });

      const pageRange = doc.bufferedPageRange();
      for (let i = 0; i < pageRange.count; i++) {
        doc.switchToPage(pageRange.start + i);
        drawFooter(doc, scan.hostname || scan.targetUrl, i + 1, pageRange.count);
      }

      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}