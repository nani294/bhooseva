const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const path = require('path');
require('dotenv').config({ path: require('path').resolve(__dirname, '.env') });

const app = express();
app.set('trust proxy', 1);

// Security middleware
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
const staticOrigins = [
  'http://localhost:5500',
  'http://127.0.0.1:5500',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
  process.env.FRONTEND_URL
].filter(Boolean).map(o => o.replace(/\/$/, ''));

// Frontend and API are served from the same Vercel domain, so same-origin
// requests are always allowed; extra origins can be listed in FRONTEND_URL.
const corsOptions = (req, callback) => {
  const origin = req.header('Origin');
  const sameOrigin = origin && req.headers.host && origin.replace(/^https?:\/\//, '') === req.headers.host;
  const ok = !origin || sameOrigin || staticOrigins.includes(origin) || process.env.NODE_ENV === 'development';
  callback(ok ? null : new Error('Not allowed by CORS'), {
    origin: ok, credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
  });
};
app.use(cors(corsOptions));

// Handle preflight requests
app.options('*', cors(corsOptions));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: { success: false, message: 'Too many requests, please try again later.' }
});
app.use('/api/', limiter);

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use(morgan('combined'));

// Uploaded files are not exposed through a public static route.

// Connect to MongoDB (cached across serverless invocations)
const connectDB = require('./utils/db');
app.use('/api', async (req, res, next) => {
  try { await connectDB(); next(); } catch (err) { next(err); }
});

// API Routes
app.use('/api/auth', require('./routes/auth'));
app.use('/api/land', require('./routes/land'));
app.use('/api/applications', require('./routes/applications'));
app.use('/api/documents', require('./routes/documents'));
app.use('/api/users', require('./routes/users'));
app.use('/api/reports', require('./routes/reports'));
app.use('/api/notifications', require('./routes/notifications'));
app.use('/api/audit', require('./routes/audit'));

// Health check
app.get('/api/health', (req, res) => {
  res.json({
    success: true,
    message: 'BhoomiSeva API is running',
    version: '1.0.0',
    timestamp: new Date().toISOString(),
    dbStatus: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ success: false, message: 'Route not found' });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  let statusCode = err.statusCode || 500;
  if (err.code === 11000) { statusCode = 400; err.message = 'A record with this value already exists.'; }
  else if (err.name === 'ValidationError' || err.name === 'CastError') statusCode = 400;
  res.status(statusCode).json({
    success: false,
    message: err.message || 'Internal Server Error',
    ...(process.env.NODE_ENV === 'development' && { stack: err.stack })
  });
});

// Local development: node server.js. On Vercel the app is imported by api/index.js instead.
if (require.main === module) {
  const PORT = process.env.PORT || 5000;
  connectDB()
    .then(() => {
      console.log('✅ MongoDB connected successfully');
      app.listen(PORT, () => {
        console.log(`🚀 BhoomiSeva server running on port ${PORT}`);
        console.log(`📡 API: http://localhost:${PORT}/api`);
      });
    })
    .catch(err => {
      console.error('❌ Startup failed:', err.message);
      process.exit(1);
    });
}

module.exports = app;
