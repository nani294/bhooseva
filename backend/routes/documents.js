const express = require('express');
const router = express.Router();
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { protect, authorize } = require('../middleware/auth');
const { Document, AuditLog } = require('../models/index');
const { extractOCRData } = require('../utils/ocrService');

// Files are held in memory and stored in MongoDB (Vercel functions have no persistent disk).
// Vercel caps request bodies at ~4.5 MB, so keep the limit just under that.
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 4 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = new Set(['.pdf','.jpg','.jpeg','.png','.doc','.docx']);
    const mimes = new Set(['application/pdf','image/jpeg','image/png','application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document']);
    if (allowed.has(path.extname(file.originalname).toLowerCase()) && mimes.has(file.mimetype)) return cb(null, true);
    cb(new Error('Invalid file type. Only PDF, JPG, PNG, DOC allowed (max 4 MB).'));
  }
});

router.use(protect);

// Upload document
router.post('/upload', upload.single('document'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, message: 'No file uploaded.' });
    if (req.body.applicationId) {
      const Application = require('../models/Application');
      const targetApp = await Application.findById(req.body.applicationId);
      if (!targetApp) { return res.status(404).json({ success: false, message: 'Application not found.' }); }
      if (req.user.role !== 'admin' && targetApp.applicant.toString() !== req.user._id.toString() && (!targetApp.assignedTo || targetApp.assignedTo.toString() !== req.user._id.toString())) {
        return res.status(403).json({ success: false, message: 'You cannot upload documents for this application.' });
      }
    }
    const storedName = Date.now() + '-' + Math.round(Math.random() * 1e9) + path.extname(req.file.originalname).toLowerCase();
    const created = await Document.create({
      originalName: req.file.originalname,
      fileName: storedName,
      filePath: `db://${storedName}`,
      data: req.file.buffer,
      fileSize: req.file.size,
      mimeType: req.file.mimetype,
      documentType: req.body.documentType || 'other',
      uploadedBy: req.user._id,
      relatedApplication: req.body.applicationId || null,
      relatedLandRecord: req.body.landRecordId || null,
      ocrStatus: 'pending'
    });
    const doc = created.toObject(); delete doc.data;
    // ── Real OCR & Fraud Consistency Check ──────────────────────────────────
    // Runs asynchronously so the upload response is returned immediately.
    // Uses tesseract.js (images) or pdf-parse (PDFs) to read the actual file.
    runOcrCheck(doc);

    await AuditLog.create({
      user: req.user._id, userName: req.user.fullName, userRole: req.user.role,
      action: 'Document Upload', module: 'document',
      details: `Uploaded ${doc.documentType}: ${doc.originalName}`,
      ipAddress: req.ip
    });
    res.status(201).json({ success: true, message: 'Document uploaded successfully.', data: doc });
  } catch (err) { next(err); }
});

// Get documents for application
router.get('/application/:applicationId', async (req, res, next) => {
  try {
    const Application = require('../models/Application');
    const app = await Application.findById(req.params.applicationId);
    
    if (!app) return res.status(404).json({ success: false, message: 'Application not found.' });

    // Authorization Check
    const isOwner = app.applicant.toString() === req.user._id.toString();
    const isAssigned = app.assignedTo && app.assignedTo.toString() === req.user._id.toString();
    const isAdmin = req.user.role === 'admin';

    if (!isOwner && !isAssigned && !isAdmin) {
      await AuditLog.create({
        user: req.user._id, userName: req.user.fullName, userRole: req.user.role,
        action: 'Unauthorized Document Access', module: 'document',
        entityId: req.params.applicationId,
        details: `User tried to access documents for application ${app.applicationId}`,
        ipAddress: req.ip, status: 'warning'
      });
      return res.status(403).json({ success: false, message: 'Access denied. You are not authorized to view these documents.' });
    }

    const docs = await Document.find({ relatedApplication: req.params.applicationId }).populate('uploadedBy', 'fullName');
    res.json({ success: true, data: docs });
  } catch (err) { next(err); }
});

// Verify document (officer)
router.patch('/:id/verify', authorize('admin', 'verification_officer', 'registrar', 'tahsildar', 'revenue_staff'), async (req, res, next) => {
  try {
    const { verificationStatus } = req.body;
    if (!['pending','verified','rejected'].includes(verificationStatus)) return res.status(400).json({ success: false, message: 'Invalid document verification status.' });
    const Application = require('../models/Application');

    const doc = await Document.findById(req.params.id);
    if (!doc) return res.status(404).json({ success: false, message: 'Document not found.' });

    // ENFORCE LOCKING: Check if user is assigned to the related application
    if (doc.relatedApplication) {
      const app = await Application.findById(doc.relatedApplication);
      const isAssigned = app && app.assignedTo && app.assignedTo.toString() === req.user._id.toString();
      if (!isAssigned && req.user.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'You are not assigned to the application associated with this document.' });
      }
    }

    doc.verificationStatus = verificationStatus;
    doc.verifiedBy = req.user._id;
    doc.verifiedAt = new Date();
    await doc.save();

    await AuditLog.create({
      user: req.user._id, userName: req.user.fullName, userRole: req.user.role,
      action: `Document ${verificationStatus}`, module: 'document',
      entityId: doc._id.toString(),
      details: `${doc.documentType} verified as ${verificationStatus}`,
      ipAddress: req.ip
    });
    res.json({ success: true, message: `Document marked as ${verificationStatus}.`, data: doc });
  } catch (err) { next(err); }
});

// Authenticated file access
router.get('/:id/file', async (req, res, next) => {
  try {
    const doc = await Document.findById(req.params.id);
    if (!doc) return res.status(404).json({ success: false, message: 'Document not found.' });
    const Application = require('../models/Application');
    const uid = req.user._id.toString();
    let allowed = req.user.role === 'admin' || (doc.uploadedBy && doc.uploadedBy.toString() === uid);
    if (!allowed && doc.relatedApplication) {
      const a = await Application.findById(doc.relatedApplication);
      if (a) {
        if (a.applicant && a.applicant.toString() === uid) allowed = true;
        else if (req.user.role !== 'citizen' && req.user.district && a.district === req.user.district) allowed = true;
      }
    }
    if (!allowed) return res.status(403).json({ success: false, message: 'Not authorized to view this document.' });
    const withData = await Document.findById(req.params.id).select('+data');
    if (!withData || !withData.data) return res.status(404).json({ success: false, message: 'File missing on server.' });
    res.set('Content-Type', withData.mimeType || 'application/octet-stream');
    res.set('Content-Disposition', `inline; filename="${encodeURIComponent(withData.originalName || 'document')}"`);
    res.send(withData.data);
  } catch (err) { next(err); }
});

// Delete document (Undo upload)
router.delete('/:id', async (req, res, next) => {
  try {
    const doc = await Document.findById(req.params.id);
    if (!doc) return res.status(404).json({ success: false, message: 'Document not found.' });

    // Ensure the document is not already processed/verified or linked to a submitted application
    if ((doc.verificationStatus !== 'pending' || doc.relatedApplication) && req.user.role !== 'admin') {
      return res.status(400).json({ success: false, message: 'Cannot delete a verified document.' });
    }

    if ((!doc.uploadedBy || doc.uploadedBy.toString() !== req.user._id.toString()) && req.user.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'Not authorized to delete this document.' });
    }

    await Document.findByIdAndDelete(req.params.id);

    await AuditLog.create({
      user: req.user._id, userName: req.user.fullName, userRole: req.user.role,
      action: 'Document Deletion', module: 'document',
      details: `Deleted ${doc.documentType}: ${doc.originalName}`,
      ipAddress: req.ip
    });

    res.json({ success: true, message: 'Document deleted successfully.' });
  } catch (err) { next(err); }
});

// Runs OCR (if not already done) and the application cross-check. Also called after an application links its documents.
function runOcrCheck(doc) {
    const work = (async () => {
      try {
        const Application = require('../models/Application');
        const fileDoc = await Document.findById(doc._id).select('+data');
        if (!fileDoc || !fileDoc.data) return;
        const fileBuffer = fileDoc.data;

        let extractedData = (doc.ocrStatus === 'completed' && doc.ocrData) ? doc.ocrData : null;
        if (!extractedData) {
          await Document.findByIdAndUpdate(doc._id, { ocrStatus: 'processing' });
          try {
            extractedData = await extractOCRData(fileBuffer, doc.mimeType, doc.originalName);
          } catch (ocrErr) {
            console.error(`[OCR] Failed on ${doc.fileName}:`, ocrErr.message);
            await Document.findByIdAndUpdate(doc._id, { ocrStatus: 'failed' });
            return;
          }
          await Document.findByIdAndUpdate(doc._id, { ocrStatus: 'completed', ocrData: extractedData });
          console.log(`[OCR] ${doc.fileName} → confidence ${extractedData.confidence}%`);
        }
        // Refresh so a link made while OCR was running is honoured
        doc = (await Document.findById(doc._id)) || doc;

        // ── Step 2: Consistency check against the application ────────────
        if (!doc.relatedApplication) return;

        const app = await Application.findById(doc.relatedApplication);
        if (!app) return;

        const mismatches = [];
        let docRiskScore = 0;

        // Helper: normalise strings for comparison (lower, trim, collapse spaces)
        const norm = (s) => (s || '').toLowerCase().trim().replace(/\s+/g, ' ');

        // Only run checks when OCR actually extracted the field (non-null)
        // Identity checks — Aadhaar / ID proof
        if (doc.documentType === 'aadhaar' || doc.documentType === 'id_proof') {
          if (extractedData.ownerName &&
              norm(extractedData.ownerName) !== norm(app.applicantName)) {
            mismatches.push('Name Mismatch (ID vs Application)');
            docRiskScore += 20;
          }
          if (extractedData.aadhaarNumber &&
              extractedData.aadhaarNumber !== app.aadhaarNumber) {
            mismatches.push('Aadhaar Mismatch (ID vs Application)');
            docRiskScore += 40;
          }
        }

        // Land document checks
        const landDocTypes = [
          'sale_deed', 'pattadar_passbook', 'mutation_deed',
          'encumbrance_certificate', 'possession_certificate', 'survey_map'
        ];
        if (landDocTypes.includes(doc.documentType)) {
          if (extractedData.surveyNumber && app.surveyNumber &&
              norm(extractedData.surveyNumber) !== norm(app.surveyNumber)) {
            mismatches.push(`Survey Number Mismatch (${doc.documentType})`);
            docRiskScore += 40;
          }
          if (extractedData.village && app.village &&
              norm(extractedData.village) !== norm(app.village)) {
            mismatches.push('Village Mismatch (Document vs Application)');
            docRiskScore += 15;
          }
          if (extractedData.district && app.district &&
              norm(extractedData.district) !== norm(app.district)) {
            mismatches.push('District Mismatch (Document vs Application)');
            docRiskScore += 15;
          }
          if (extractedData.extent && app.extent &&
              norm(extractedData.extent) !== norm(app.extent)) {
            mismatches.push('Extent Mismatch (Document vs Application)');
            docRiskScore += 25;
          }
        }

        if (mismatches.length > 0) {
          app.isFlagged = true;
          app.fraudScore = (app.fraudScore || 0) + docRiskScore;
          mismatches.forEach(m => {
            if (!app.flagReasons.includes(m)) app.flagReasons.push(m);
          });
          await app.save();

          await AuditLog.create({
            action: 'Document Inconsistency Detected', module: 'document',
            entityId: app._id,
            details: `Real OCR mismatches in ${doc.documentType}: ${mismatches.join(', ')} (confidence: ${extractedData.confidence}%)`,
            ipAddress: 'System'
          });

          console.log(`[OCR] Fraud flags raised for app ${app.applicationId}: ${mismatches.join(', ')}`);
        }
      } catch (err) {
        console.error('[OCR] Background task error:', err);
        await Document.findByIdAndUpdate(doc._id, { ocrStatus: 'failed' }).catch(() => {});
      }
    })();
    // On Vercel, keep the function alive until background OCR finishes.
    try { require('@vercel/functions').waitUntil(work); } catch (e) { /* local / non-Vercel: promise just runs */ }
    return work;
}

router.runOcrCheck = runOcrCheck;
module.exports = router;
