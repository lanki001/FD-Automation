// Load environment variables FIRST
require('dotenv').config();

const express = require('express');
const nodemailer = require('nodemailer');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const PDFDocument = require('pdfkit');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const logsDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir);

// Returns today's date string e.g. "2026-03-01"
const logDateStamp = () => new Date().toISOString().slice(0, 10);

// Returns a full timestamp for each line e.g. "[2026-03-01 14:32:05]"
const logTimeStamp = () => {
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  return `[${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}]`;
};

// Strip emoji and box-drawing chars so log files are clean plain text
const cleanForFile = (str) =>
  String(str)
    .replace(/\x1B\[[0-9;]*m/g, '')
    .replace(/[^\x00-\x7F]/g, (c) => {
      // Keep common punctuation, replace decorative unicode with readable text
      const map = { '\u2705': '[OK]', '\u274C': '[ERR]', '\u26A0': '[WARN]', '\u2714': '[OK]' };
      return map[c] || '';
    })
    .trim();

// Write a line to a log file (appended, never overwritten)
const writeToLog = (level, args) => {
  const message = args.map(a =>
    a instanceof Error ? `${a.message} | ${a.stack}` :
    typeof a === 'object' && a !== null ? JSON.stringify(a) : String(a)
  ).join(' ');

  const line = `${logTimeStamp()} [${level}] ${cleanForFile(message)}\n`;
  const date = logDateStamp();

  // Always write to the combined app log
  fs.appendFile(path.join(logsDir, `app-${date}.log`), line, () => {});

  // Errors and warnings also go to a dedicated error log for quick scanning
  if (level === 'ERROR' || level === 'WARN') {
    fs.appendFile(path.join(logsDir, `error-${date}.log`), line, () => {});
  }
};

// Override the three console methods.
// Each still prints to the terminal AND now also writes to file.
const _origLog   = console.log.bind(console);
const _origWarn  = console.warn.bind(console);
const _origError = console.error.bind(console);

console.log = (...args) => { writeToLog('INFO',  args); _origLog(...args);   };
console.warn  = (...args) => { writeToLog('WARN',  args); _origWarn(...args);  };
console.error = (...args) => { writeToLog('ERROR', args); _origError(...args); };

// Catch unhandled crashes and write them to the log before the process dies
process.on('uncaughtException', (err) => {
  writeToLog('FATAL', [`Uncaught Exception: ${err.message}`, err.stack || '']);
  _origError('FATAL uncaughtException:', err);
  process.exit(1);
});
process.on('unhandledRejection', (reason) => {
  writeToLog('FATAL', [`Unhandled Promise Rejection: ${String(reason)}`]);
  _origError('FATAL unhandledRejection:', reason);
});

// Daily log rotation: delete log files older than 30 days
const rotateLogs = () => {
  const cutoff = Date.now() - (30 * 24 * 60 * 60 * 1000);
  fs.readdir(logsDir, (err, files) => {
    if (err || !files) return;
    files.forEach(file => {
      if (!file.endsWith('.log')) return;
      const filePath = path.join(logsDir, file);
      fs.stat(filePath, (err, stats) => {
        if (!err && stats.mtimeMs < cutoff) fs.unlink(filePath, () => {});
      });
    });
  });
};
setInterval(rotateLogs, 24 * 60 * 60 * 1000);
rotateLogs();

app.use(cors({
  origin: process.env.APP_URL || 'http://localhost:3000',
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '10kb' })); // Prevent oversized request bodies (a cheap attack vector)

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; style-src 'self' 'unsafe-inline'");
  next();
});

app.use(express.static(path.join(__dirname, 'public')));
app.use('/images', express.static(path.join(__dirname, 'images')));

// BLOCK sensitive files from ever being served, even if misconfigured elsewhere
app.use((req, res, next) => {
  const blocked = ['.env', '.db', 'server.js', 'package.json', 'package-lock.json', '/logs/'];
  if (blocked.some(f => req.path.includes(f))) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
});

// Serve frontend at root
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});


const loginAttempts = new Map(); // { ip -> { count, firstAttempt } }

const MAX_LOGIN_ATTEMPTS = 10;
const LOCKOUT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes

const checkRateLimit = (ip) => {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry) return { allowed: true };
  if (now - entry.firstAttempt > LOCKOUT_WINDOW_MS) {
    loginAttempts.delete(ip);
    return { allowed: true };
  }
  if (entry.count >= MAX_LOGIN_ATTEMPTS) {
    const waitMinutes = Math.ceil((LOCKOUT_WINDOW_MS - (now - entry.firstAttempt)) / 60000);
    return { allowed: false, waitMinutes };
  }
  return { allowed: true };
};

const recordFailedAttempt = (ip) => {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now - entry.firstAttempt > LOCKOUT_WINDOW_MS) {
    loginAttempts.set(ip, { count: 1, firstAttempt: now });
  } else {
    entry.count++;
  }
};

const clearAttempts = (ip) => loginAttempts.delete(ip);

// Clean up stale rate limit entries every hour
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of loginAttempts.entries()) {
    if (now - entry.firstAttempt > LOCKOUT_WINDOW_MS) loginAttempts.delete(ip);
  }
}, 60 * 60 * 1000);

// Track recent submissions to prevent duplicates
const recentSubmissions = new Map();

const bcrypt = require('bcrypt');
const BCRYPT_ROUNDS = 12; // How many times bcrypt scrambles the password. Higher = slower to crack. 12 is the sweet spot.

const hashPassword = async (password) => {
  return bcrypt.hash(password, BCRYPT_ROUNDS);
};

const verifyPassword = async (plaintext, hash) => {
  return bcrypt.compare(plaintext, hash);
};

// Generate session token
const generateSessionToken = () => {
  return crypto.randomBytes(32).toString('hex');
};

// Audit log helper
const logAudit = (userId, username, action, details, ipAddress) => {
  const id = `audit_${Date.now()}_${Math.random().toString(36).substr(2, 5)}`;
  db.run(
    `INSERT INTO audit_logs (id, userId, username, action, details, timestamp, ipAddress) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [id, userId, username, action, details ? JSON.stringify(details) : null, new Date().toISOString(), ipAddress || null]
  );
};

const IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes

const requireAuth = (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  db.get('SELECT * FROM sessions WHERE token = ?', [token], (err, session) => {
    if (err || !session) return res.status(401).json({ error: 'Unauthorized' });

    // Check absolute expiry (8 hours)
    if (Date.now() > session.expiresAt) {
      db.run('DELETE FROM sessions WHERE token = ?', [token]);
      return res.status(401).json({ error: 'Session expired' });
    }

    // Check idle timeout (30 minutes since last activity)
    const lastActivity = session.lastActivity || session.createdAt;
    if (Date.now() - new Date(lastActivity).getTime() > IDLE_TIMEOUT_MS) {
      db.run('DELETE FROM sessions WHERE token = ?', [token]);
      return res.status(401).json({ error: 'Session expired due to inactivity' });
    }

    // Update last activity timestamp on every authenticated request
    db.run('UPDATE sessions SET lastActivity = ? WHERE token = ?', [new Date().toISOString(), token]);

    req.user = { id: session.userId, username: session.username, email: session.email, role: session.role };
    next();
  });
};

// Admin middleware
const requireAdmin = (req, res, next) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
};

// Initialize SQLite Database
const db = new sqlite3.Database('./fd_database.db', (err) => {
  if (err) console.error('Database error:', err);
  else console.log('✅ Database connected');
});

// Create tables
db.serialize(() => {
  // Users table — added mustChangePassword column for first-login enforcement
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      passwordFormat TEXT DEFAULT 'sha256',
      email TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      createdAt TEXT NOT NULL,
      createdBy TEXT,
      lastLogin TEXT,
      mustChangePassword INTEGER DEFAULT 0
    )
  `);

  // Safe migration: add mustChangePassword to existing installs
  db.run(`ALTER TABLE users ADD COLUMN mustChangePassword INTEGER DEFAULT 0`, () => {});


  db.get('SELECT id FROM users WHERE username = ?', ['admin'], async (err, existing) => {
    if (!existing) {
      // Generate a random 16-character password — letters and numbers
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
      let tempPassword = '';
      for (let i = 0; i < 16; i++) {
        tempPassword += chars[Math.floor(Math.random() * chars.length)];
      }
      const adminId = 'admin_' + Date.now();
      const hashedPassword = await hashPassword(tempPassword);
      db.run(
        `INSERT OR IGNORE INTO users (id, username, password, email, role, createdAt, mustChangePassword) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [adminId, 'admin', hashedPassword, 'admin@ibile.com', 'admin', new Date().toISOString(), 1],
        () => {
          console.log('\n╔══════════════════════════════════════════════════════╗');
          console.log('║        ⚠️  FIRST-TIME ADMIN SETUP REQUIRED           ║');
          console.log('║                                                      ║');
          console.log(`║  Username: admin                                     ║`);
          console.log(`║  Temp Password: ${tempPassword}              ║`);
          console.log('║                                                      ║');
          console.log('║  You MUST change this password on first login.       ║');
          console.log('║  This message will NOT appear again.                 ║');
          console.log('╚══════════════════════════════════════════════════════╝\n');
        }
      );
    }
  });

  db.run(`
    CREATE TABLE IF NOT EXISTS customers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT NOT NULL,
      address TEXT,
      amount REAL NOT NULL,
      tenure INTEGER NOT NULL,
      rate REAL NOT NULL,
      maturityAmount REAL NOT NULL,
      depositDate TEXT NOT NULL,
      maturityDate TEXT NOT NULL,
      status TEXT DEFAULT 'active',
      reminderSent TEXT DEFAULT 'no',
      maturityEmailSent TEXT DEFAULT 'no',
      reinvestPrincipal TEXT DEFAULT 'no',
      reinvestBoth TEXT DEFAULT 'no',
      parentDepositId TEXT
    )
  `);

  // Add createdBy column to customers if it doesn't exist (safe migration)
  db.run(`ALTER TABLE customers ADD COLUMN createdBy TEXT`, () => {});

  // Add productType column to customers if it doesn't exist (safe migration)
  db.run(`ALTER TABLE customers ADD COLUMN productType TEXT DEFAULT 'Fixed Deposit'`, () => {});

  // Invite tokens table for email-based user onboarding
  db.run(`
    CREATE TABLE IF NOT EXISTS invite_tokens (
      token TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      createdBy TEXT NOT NULL,
      createdAt TEXT NOT NULL,
      expiresAt TEXT NOT NULL,
      usedAt TEXT
    )
  `);

  // Sessions stored in DB so they survive server restarts
  db.run(`
    CREATE TABLE IF NOT EXISTS sessions (
      token     TEXT PRIMARY KEY,
      userId    TEXT NOT NULL,
      username  TEXT NOT NULL,
      email     TEXT NOT NULL,
      role      TEXT NOT NULL,
      expiresAt INTEGER NOT NULL,
      createdAt TEXT NOT NULL,
      lastActivity TEXT
    )
  `);

  // Safe migration: add lastActivity to existing installs
  db.run(`ALTER TABLE sessions ADD COLUMN lastActivity TEXT`, () => {});

  // Clean up expired sessions on startup
  db.run(`DELETE FROM sessions WHERE expiresAt < ?`, [Date.now()]);

  db.run(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      username TEXT NOT NULL,
      action TEXT NOT NULL,
      details TEXT,
      timestamp TEXT NOT NULL,
      ipAddress TEXT
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS email_logs (
      id TEXT PRIMARY KEY,
      customerId TEXT NOT NULL,
      customerName TEXT NOT NULL,
      email TEXT NOT NULL,
      status TEXT NOT NULL,
      sentAt TEXT NOT NULL,
      type TEXT NOT NULL,
      pdfPath TEXT,
      messageId TEXT
    )
  `);
});

// Create PDF directory
const pdfDir = path.join(__dirname, 'pdfs');
if (!fs.existsSync(pdfDir)) {
  fs.mkdirSync(pdfDir);
}

// Create images directory
const imagesDir = path.join(__dirname, 'images');
if (!fs.existsSync(imagesDir)) {
  fs.mkdirSync(imagesDir);
}

// Email Configuration
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

//Test email connection
transporter.verify(function(error, success) {
  if (error) {
    console.log('❌ Email configuration error:', error.message);
  } else {
    console.log('✅ Email server is ready');
  }
});

// Helper Functions (keep all existing helper functions)
const calculateMaturityAmount = (amount, rate, tenure) => {
  const principal = parseFloat(amount);
  const r = parseFloat(rate) / 100;
  const t = parseInt(tenure) / 365;
  return (principal * (1 + r * t)).toFixed(2);
};

const calculateMaturityDate = (depositDate, tenure) => {
  const date = new Date(depositDate);
  date.setDate(date.getDate() + parseInt(tenure));
  return date.toISOString();
};

const calculateInterest = (amount, rate, tenure) => {
  const principal = parseFloat(amount);
  const r = parseFloat(rate) / 100;
  const t = parseInt(tenure) / 365;
  return (principal * r * t).toFixed(2);
};

const calculateWHT = (interest) => {
  return (parseFloat(interest) * 0.10).toFixed(2);
};

const imageExists = (imagePath) => {
  try {
    return fs.existsSync(imagePath);
  } catch (err) {
    return false;
  }
};

// [Keep all existing functions: generatePDFCertificate, sendMaturityReminderEmail, 
// processAutomaticReinvestment, checkMaturityReminders - they remain the same]

// AUTH API ROUTES

// 1. Login — with rate limiting, bcrypt verification, and failed-attempt logging
app.post('/api/auth/login', async (req, res) => {
  const ip = req.ip || req.connection.remoteAddress;

  // RATE LIMIT CHECK: Block repeated failed attempts from the same IP
  const rateCheck = checkRateLimit(ip);
  if (!rateCheck.allowed) {
    logAudit('system', 'system', 'LOGIN_BLOCKED_RATE_LIMIT', { ip }, ip);
    return res.status(429).json({
      error: `Too many failed login attempts. Please wait ${rateCheck.waitMinutes} minute(s) before trying again.`
    });
  }

  const { password } = req.body;
  const username = (req.body.username || '').toLowerCase().trim();

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  // Basic input sanity check — username should never be very long
  if (username.length > 50 || password.length > 128) {
    return res.status(400).json({ error: 'Invalid input' });
  }

  db.get('SELECT * FROM users WHERE LOWER(username) = ?', [username], async (err, user) => {
    if (err) return res.status(500).json({ error: 'Database error' });

    // TIMING-SAFE: Even if user doesn't exist, we still run bcrypt to prevent
    // "timing attacks" where an attacker can tell if a username exists by how fast we respond.
    const dummyHash = '$2b$12$invalidhashfortimingprotection00000000000000000000000';

    let passwordMatch = false;

    if (user) {
      const format = user.passwordFormat || 'sha256';

      if (format === 'bcrypt') {
        // ── New format: standard bcrypt comparison ─────────────
        passwordMatch = await verifyPassword(password, user.password);

      } else {
        // ── Legacy format: SHA-256 comparison ──────────────────
        // This handles all existing users who were created before
        // the security upgrade. We verify the old way, then
        // SILENTLY RE-HASH their password as bcrypt so that next
        // time they log in, they'll use the secure path.
        const sha256Hash = require('crypto').createHash('sha256').update(password).digest('hex');
        passwordMatch = (sha256Hash === user.password);

        if (passwordMatch) {
          // Transparently upgrade: save as bcrypt, mark format as upgraded
          const newBcryptHash = await hashPassword(password);
          db.run(
            `UPDATE users SET password = ?, passwordFormat = 'bcrypt' WHERE id = ?`,
            [newBcryptHash, user.id]
          );
          console.log(`🔐 Auto-upgraded password for ${user.username} from SHA-256 → bcrypt`);
        }
      }
    } else {
      // User not found — run bcrypt anyway to prevent timing attacks
      await verifyPassword(password, dummyHash).catch(() => {});
    }

    if (!user || !passwordMatch) {
      // LOG THE FAILED ATTEMPT — now visible in your audit log
      recordFailedAttempt(ip);
      logAudit(
        user ? user.id : 'unknown',
        username,
        'LOGIN_FAILED',
        { reason: !user ? 'unknown_username' : 'wrong_password', ip },
        ip
      );
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Successful login — clear failed attempt counter for this IP
    clearAttempts(ip);

    const token = generateSessionToken();
    const expiresAt = Date.now() + (8 * 60 * 60 * 1000); // 8 hours

    db.run(
      `INSERT OR REPLACE INTO sessions (token, userId, username, email, role, expiresAt, createdAt, lastActivity)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [token, user.id, user.username, user.email, user.role, expiresAt, new Date().toISOString(), new Date().toISOString()]
    );

    db.run('UPDATE users SET lastLogin = ? WHERE id = ?', [new Date().toISOString(), user.id]);

    logAudit(user.id, user.username, 'LOGIN', { username: user.username }, ip);

    res.json({
      success: true,
      token,
      mustChangePassword: user.mustChangePassword === 1, // Frontend should redirect to change-password if true
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role
      }
    });
  });
});

// 2. Logout
app.post('/api/auth/logout', requireAuth, (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  logAudit(req.user.id, req.user.username, 'LOGOUT', null, req.ip);
  db.run('DELETE FROM sessions WHERE token = ?', [token]);
  res.json({ success: true, message: 'Logged out successfully' });
});

// 3. Verify session
app.get('/api/auth/verify', requireAuth, (req, res) => {
  res.json({ success: true, user: req.user });
});

// PASSWORD STRENGTH VALIDATOR
// Think of this as the rule on the door: "Password must be this strong to enter."
const validatePasswordStrength = (password) => {
  if (!password) return 'Password is required';
  if (!/[A-Z]/.test(password)) return 'Password must contain at least one uppercase letter (A-Z)';
  if (!/[a-z]/.test(password)) return 'Password must contain at least one lowercase letter (a-z)';
  if (!/[0-9]/.test(password)) return 'Password must contain at least one number (0-9)';
  if (!/[^A-Za-z0-9]/.test(password)) return 'Password must contain at least one special character (e.g. @, #, $, !)';
  return null; // null means valid
};

// 4. Change password — with strong password policy + bcrypt
app.post('/api/auth/change-password', requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  if (!currentPassword || !newPassword) {
    return res.status(400).json({ error: 'Current and new password required' });
  }

  const strengthError = validatePasswordStrength(newPassword);
  if (strengthError) return res.status(400).json({ error: strengthError });

  db.get('SELECT * FROM users WHERE id = ?', [req.user.id], async (err, user) => {
    if (err || !user) return res.status(500).json({ error: 'User not found' });

    const currentMatch = await verifyPassword(currentPassword, user.password);
    if (!currentMatch) {
      logAudit(user.id, user.username, 'PASSWORD_CHANGE_FAILED', { reason: 'wrong_current_password' }, req.ip);
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    const newHash = await hashPassword(newPassword);
    db.run(
      'UPDATE users SET password = ?, mustChangePassword = 0 WHERE id = ?',
      [newHash, req.user.id],
      (err) => {
        if (err) return res.status(500).json({ error: 'Failed to update password' });
        logAudit(user.id, user.username, 'PASSWORD_CHANGED', null, req.ip);
        res.json({ success: true, message: 'Password updated successfully' });
      }
    );
  });
});

// ADMIN USER MANAGEMENT ROUTES

// 5. Get all users (admin only)
app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  db.all(
    'SELECT id, username, email, role, createdAt, createdBy, lastLogin FROM users ORDER BY createdAt DESC',
    (err, users) => {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }
      res.json(users);
    }
  );
});

// 6. Create new user (admin only) — now uses bcrypt + strong password policy
app.post('/api/admin/users', requireAuth, requireAdmin, async (req, res) => {
  const { password, email, role } = req.body;
  const username = (req.body.username || '').toLowerCase().trim();

  if (!username || !password || !email) {
    return res.status(400).json({ error: 'Username, password, and email required' });
  }

  if (!['admin', 'user'].includes(role)) {
    return res.status(400).json({ error: 'Invalid role. Must be "admin" or "user"' });
  }

  const strengthError = validatePasswordStrength(password);
  if (strengthError) return res.status(400).json({ error: strengthError });

  const userId = 'user_' + Date.now();
  const hashedPassword = await hashPassword(password);

  db.run(
    `INSERT INTO users (id, username, password, passwordFormat, email, role, createdAt, createdBy) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [userId, username, hashedPassword, 'bcrypt', email, role, new Date().toISOString(), req.user.id],
    (err) => {
      if (err) {
        if (err.message.includes('UNIQUE')) {
          return res.status(400).json({ error: 'Username already exists' });
        }
        return res.status(500).json({ error: 'Database error' });
      }

      res.json({
        success: true,
        message: 'User created successfully',
        user: { id: userId, username, email, role }
      });
      logAudit(req.user.id, req.user.username, 'CREATE_USER', { newUsername: username, role }, req.ip);
    }
  );
});

// 7. Reset user password (admin only) — sends a password-reset link to the user's email
app.post('/api/admin/users/:userId/reset-password', requireAuth, requireAdmin, async (req, res) => {
  const { userId } = req.params;

  db.get('SELECT * FROM users WHERE id = ?', [userId], async (err, user) => {
    if (err || !user) return res.status(404).json({ error: 'User not found' });

    // Generate a reset token (reuse invite_tokens table)
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString(); // 48 hours

    db.run(
      `INSERT INTO invite_tokens (token, email, name, role, createdBy, createdAt, expiresAt) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [token, user.email, user.username, user.role, req.user.id, new Date().toISOString(), expiresAt],
      async (err) => {
        if (err) return res.status(500).json({ error: 'Database error' });

        const resetUrl = `${process.env.APP_URL || 'http://localhost:3001'}/set-password.html?token=${token}`;

        const html = `
          <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
            <h2 style="color: #1e293b;">IBILE Microfinance Bank</h2>
            <h3 style="color: #4f46e5;">Password Reset Request</h3>
            <p>Hello <strong>${user.username}</strong>,</p>
            <p>An admin has requested a password reset for your account on the IBILE Fixed Deposit System.</p>
            <p>Click the button below to set a new password. This link expires in <strong>48 hours</strong>.</p>
            <div style="text-align:center; margin: 30px 0;">
              <a href="${resetUrl}" style="background:#4f46e5;color:white;padding:14px 28px;border-radius:8px;text-decoration:none;font-weight:bold;font-size:16px;">
                Reset My Password
              </a>
            </div>
            <p style="font-size:12px;color:#9ca3af;">If you didn't expect this email, please contact your administrator.</p>
            <hr style="border:none;border-top:1px solid #e5e7eb;margin:20px 0;">
            <p style="font-size:11px;color:#9ca3af;">IBILE Microfinance Bank Limited — Automated System</p>
          </div>
        `;

        try {
          await transporter.sendMail({
            from: { name: 'IBILE MFB System', address: process.env.EMAIL_USER },
            to: user.email,
            subject: 'Reset your IBILE MFB password',
            html
          });

          logAudit(req.user.id, req.user.username, 'RESET_PASSWORD_LINK_SENT', { targetUser: user.username, email: user.email }, req.ip);
          res.json({ success: true, message: `Password reset link sent to ${user.email}` });
        } catch (emailErr) {
          res.status(500).json({ error: 'Token created but email failed: ' + emailErr.message });
        }
      }
    );
  });
});

// 8. Update user role (admin only)
app.patch('/api/admin/users/:userId/role', requireAuth, requireAdmin, (req, res) => {
  const { userId } = req.params;
  const { role } = req.body;

  if (!['admin', 'user'].includes(role)) {
    return res.status(400).json({ error: 'Invalid role. Must be "admin" or "user"' });
  }

  // Prevent self-demotion
  if (userId === req.user.id && role !== 'admin') {
    return res.status(400).json({ error: 'Cannot change your own admin role' });
  }

  db.run(
    'UPDATE users SET role = ? WHERE id = ?',
    [role, userId],
    function(err) {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }

      if (this.changes === 0) {
        return res.status(404).json({ error: 'User not found' });
      }

      res.json({ success: true, message: 'User role updated successfully' });
    }
  );
});

// 9. Delete user (admin only)
app.delete('/api/admin/users/:userId', requireAuth, requireAdmin, (req, res) => {
  const { userId } = req.params;

  // Prevent self-deletion
  if (userId === req.user.id) {
    return res.status(400).json({ error: 'Cannot delete your own account' });
  }

  db.run(
    'DELETE FROM users WHERE id = ?',
    [userId],
    function(err) {
      if (err) {
        return res.status(500).json({ error: 'Database error' });
      }

      if (this.changes === 0) {
        return res.status(404).json({ error: 'User not found' });
      }

      // Invalidate all sessions for this user
      db.run('DELETE FROM sessions WHERE userId = ?', [userId]);

      res.json({ success: true, message: 'User deleted successfully' });
    }
  );
});

// 10. Get admin statistics (admin only)
app.get('/api/admin/statistics', requireAuth, requireAdmin, (req, res) => {
  const stats = {};

  db.get('SELECT COUNT(*) as count FROM users', (err, row) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    stats.totalUsers = row.count;

    db.get('SELECT COUNT(*) as count FROM users WHERE role = "admin"', (err, row) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      stats.adminUsers = row.count;

      db.get('SELECT COUNT(*) as count FROM customers', (err, row) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        stats.totalCustomers = row.count;

        db.get('SELECT COUNT(*) as count FROM email_logs WHERE status = "sent"', (err, row) => {
          if (err) return res.status(500).json({ error: 'Database error' });
          stats.emailsSent = row.count;

          db.get('SELECT SUM(amount) as total FROM customers WHERE status = "active"', (err, row) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            stats.totalActiveDeposits = row.total || 0;

            res.json({ success: true, statistics: stats });
          });
        });
      });
    });
  });
});


const generatePDFCertificate = (customerData) => {
  // Copy the entire function from your original server.js
  return new Promise((resolve, reject) => {
    const fileName = `FD_${customerData.customerId}_${Date.now()}.pdf`;
    const filePath = path.join(pdfDir, fileName);
    
    const doc = new PDFDocument({ 
      size: 'A4', 
      margins: { top: 38, bottom: 50, left: 50, right: 50 } 
    });
    
    const stream = fs.createWriteStream(filePath);
    doc.pipe(stream);

    const interest = calculateInterest(customerData.amount, customerData.rate, customerData.tenure);
    const wht = calculateWHT(interest);
    const netInterest = (parseFloat(interest) - parseFloat(wht)).toFixed(2);
    const amountPayable = (parseFloat(customerData.amount) + parseFloat(netInterest)).toFixed(2);

    // IBILE VAULT: interest paid upfront, only principal returned at maturity
    const isVault = customerData.productType === 'IBILE VAULT INVESTMENT - Corporate' || customerData.productType === 'IBILE VAULT INVESTMENT - Individual';

    const logoPath      = path.join(imagesDir, 'logo.png');
    const phoneIconPath = path.join(imagesDir, 'phone.png');
    const emailIconPath = path.join(imagesDir, 'email.png');
    const webIconPath   = path.join(imagesDir, 'web.png');
    const locIconPath   = path.join(imagesDir, 'location.png');
    const pageWidth     = 595.28;
    const marginLeft    = 50;
    const marginRight   = 50;

    // ── HEADER ──────────────────────────────────────────────
    // Log icon status on generation
    console.log(`🖼️  Header icons — location:${imageExists(locIconPath)?'✅':'❌'}  phone:${imageExists(phoneIconPath)?'✅':'❌'}  email:${imageExists(emailIconPath)?'✅':'❌'}  web:${imageExists(webIconPath)?'✅':'❌'}`);

    // Logo — left side, vertically centred in header block (y=38 to y=118)
    const logoX = marginLeft;
    const logoY = 38;
    const logoW = 80;
    const logoH = 80;
    if (imageExists(logoPath)) {
      try {
        doc.image(logoPath, logoX, logoY, { width: logoW, height: logoH });
      } catch (err) {
        console.log('⚠️ Could not load logo:', err.message);
      }
    } else {
      console.log('⚠️ logo.png not found in images/');
    }

    // RC: 1336724 — top-right corner, same line as logo top
    doc.fontSize(8)
       .font('Helvetica')
       .fillColor('#555555')
       .text('RC: 1336724', marginLeft, logoY, { align: 'right', width: pageWidth - marginLeft - marginRight });

    // Text block starts to the right of the logo
    const hX = logoX + logoW + 20;           // ~150
    const textWidth = pageWidth - hX - marginRight;

    // Bank name — bold, larger, vertically positioned ~middle-top of logo
    doc.fontSize(12)
       .font('Helvetica-Bold')
       .fillColor('#000000')
       .text('IBILE MICROFINANCE BANK LIMITED', hX, logoY + 14, { width: textWidth });

    // Address line — with location icon
    const addrY = logoY + 36;
    if (imageExists(locIconPath)) {
      try {
        doc.image(locIconPath, hX, addrY + 1, { width: 9, height: 9 });
      } catch (err) {
        console.log('⚠️ Could not load location icon:', err.message);
      }
    }
    doc.fontSize(9)
       .font('Helvetica')
       .fillColor('#000000')
       .text('428, Obafemi Awolowo Way, Ikeja, Lagos.', hX + 9 + 4, addrY, { width: textWidth - 13 });

    // Contact line — phone | email | web all on one row, tightly spaced
    const contactY = logoY + 48;
    const gap = 12; // gap between each item
    const iconW = 9;
    const iconTextGap = 4;

    const phoneText = '+234 700 444 1444';
    const emailText = 'info@ibilemfb.com';
    const webText   = 'www.ibilemfb.com';

    // Measure text widths at 9pt Helvetica
    doc.fontSize(9).font('Helvetica');
    const phoneW = doc.widthOfString(phoneText);
    const emailW = doc.widthOfString(emailText);

    // Phone icon + number
    if (imageExists(phoneIconPath)) {
      try {
        doc.image(phoneIconPath, hX, contactY + 1, { width: iconW, height: iconW });
      } catch (err) {
        console.log('⚠️ Could not load phone icon:', err.message);
      }
    }
    doc.fontSize(9).font('Helvetica').fillColor('#000000')
       .text(phoneText, hX + iconW + iconTextGap, contactY);

    // Email icon + address — snug after phone
    const emailX = hX + iconW + iconTextGap + phoneW + gap;
    if (imageExists(emailIconPath)) {
      try {
        doc.image(emailIconPath, emailX, contactY + 1, { width: iconW, height: iconW });
      } catch (err) {
        console.log('⚠️ Could not load email icon:', err.message);
      }
    }
    doc.fontSize(9).font('Helvetica').fillColor('#000000')
       .text(emailText, emailX + iconW + iconTextGap, contactY);

    // Web icon + url — snug after email
    const webX = emailX + iconW + iconTextGap + emailW + gap;
    if (imageExists(webIconPath)) {
      try {
        doc.image(webIconPath, webX, contactY + 1, { width: iconW, height: iconW });
      } catch (err) {
        console.log('⚠️ Could not load web icon:', err.message);
      }
    }
    doc.fontSize(9).font('Helvetica').fillColor('#000000')
       .text(webText, webX + iconW + iconTextGap, contactY);


    // Date, customer name and address block
    const depositDateFormatted = new Date(customerData.depositDate).toLocaleDateString('en-US', {
      year: 'numeric', month: 'long', day: 'numeric'
    });

    // Body starts below the header divider line
    const bodyStartY = logoY + logoH + 24;

    doc.fontSize(10)
       .font('Helvetica')
       .text(depositDateFormatted, marginLeft, bodyStartY);

    doc.moveDown(1)
       .font('Helvetica-Bold')
       .text(customerData.name.toUpperCase(), marginLeft);

    if (customerData.address) {
      doc.font('Helvetica')
         .text(customerData.address.toUpperCase(), marginLeft);
    }

    doc.moveDown(1)
       .fontSize(11)
       .font('Helvetica-Bold')
       .text('Dear Sir/Ma,', marginLeft);

    doc.moveDown(1)
       .fontSize(11)
       .font('Helvetica-Bold')
       .text(isVault ? 'IBILE VAULT INVESTMENT' : 'INVESTMENT IN FIXED DEPOSIT', { underline: true, align: 'center' });

    doc.moveDown(1)
       .fontSize(10)
       .font('Helvetica')
       .text('We hereby confirm your investment with the bank as detailed below:', marginLeft);

    const startY = doc.y + 15;
    const lineHeight = 20;

    doc.fontSize(10)
       .font('Helvetica-Bold')
       .text('NAME:', marginLeft, startY);
    doc.font('Helvetica')
       .text(customerData.name, 250, startY);

    doc.font('Helvetica-Bold')
       .text('AMOUNT:', marginLeft, startY + lineHeight * (isVault ? 1 : 2));
    doc.font('Helvetica')
       .text(`N${parseFloat(customerData.amount).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`, 250, startY + lineHeight * (isVault ? 1 : 2));

    doc.font('Helvetica-Bold')
       .text('PRODUCT TYPE:', marginLeft, startY + lineHeight * (isVault ? 2 : 1));
    doc.font('Helvetica')
       .text(customerData.productType || 'Fixed Deposit', 250, startY + lineHeight * (isVault ? 2 : 1));

    doc.font('Helvetica-Bold')
       .text('TENOR:', marginLeft, startY + lineHeight * 3);
    doc.font('Helvetica')
       .text(`${customerData.tenure} days`, 250, startY + lineHeight * 3);

    doc.font('Helvetica-Bold')
       .text('EFFECTIVE DATE:', marginLeft, startY + lineHeight * 4);
    doc.font('Helvetica')
       .text(new Date(customerData.depositDate).toLocaleDateString('en-US', { 
         year: 'numeric', month: 'long', day: 'numeric' 
       }), 250, startY + lineHeight * 4);

    doc.font('Helvetica-Bold')
       .text('MATURITY DATE:', marginLeft, startY + lineHeight * 5);
    doc.font('Helvetica')
       .text(new Date(customerData.maturityDate).toLocaleDateString('en-US', { 
         year: 'numeric', month: 'long', day: 'numeric' 
       }), 250, startY + lineHeight * 5);

    doc.font('Helvetica-Bold')
       .text('INTEREST RATE:', marginLeft, startY + lineHeight * 6);
    doc.font('Helvetica')
       .text(`${customerData.rate}% per annum`, 250, startY + lineHeight * 6);

    doc.font('Helvetica-Bold')
       .text(isVault ? 'INTEREST AMOUNT (UPFRONT):' : 'INTEREST AMOUNT:', marginLeft, startY + lineHeight * 7);
    doc.font('Helvetica')
       .text(`N${parseFloat(interest).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`, 250, startY + lineHeight * 7);

    doc.font('Helvetica-Bold')
       .text('WHT:', marginLeft, startY + lineHeight * 8);
    doc.font('Helvetica')
       .text(`N${parseFloat(wht).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`, 250, startY + lineHeight * 8);

    doc.font('Helvetica-Bold')
       .text('AMOUNT PAYABLE AT MATURITY:', marginLeft, startY + lineHeight * 9);
    doc.font('Helvetica')
       .text(`N${parseFloat(isVault ? customerData.amount : amountPayable).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`, 250, startY + lineHeight * 9);

    doc.moveDown(1.5)
       .fontSize(9)
       .font('Helvetica')
       .text('Interest rate is subject to ', marginLeft, startY + lineHeight * 10 + 5, { continued: true })
       .font('Helvetica-Bold')
       .text('10%', { continued: true })
       .font('Helvetica')
       .text(' statutory withholding tax (WHT).');

    doc.moveDown(0.8)
       .font('Helvetica')
       .text('Please we will expect your advice on roll over/liquidation one week prior to maturity date on your investment. In event that we do not receive such advice from you on maturity; your investment will be rolled over at the prevailing market rate.', marginLeft, doc.y, { align: 'justify' });

    if (isVault) {
      doc.moveDown(0.8)
         .font('Helvetica')
         .text('Your interest has been paid upfront (net of WHT). At maturity, only your principal will be returned to you.', marginLeft, doc.y, { align: 'justify' });
    } else {
      doc.moveDown(0.8)
         .text('Liquidation of your investment before maturity will attract a charge to be deducted from the interest maturity value at ', marginLeft, doc.y, { continued: true, align: 'justify' })
         .font('Helvetica-Bold')
         .text('40%', { continued: true })
         .font('Helvetica')
         .text('(0-50% of the deposit tenor), ', { continued: true })
         .font('Helvetica-Bold')
         .text('35%', { continued: true })
         .font('Helvetica')
         .text('(51-74% of the deposit tenor), ', { continued: true })
         .font('Helvetica-Bold')
         .text('30%', { continued: true })
         .font('Helvetica')
         .text('(75-99% of the deposit tenor) of the accrued interest.');
    }


    doc.moveDown(0.8)
       .font('Helvetica')
       .text('If not stamped with an', marginLeft, doc.y, { continued: true })
       .font('Helvetica-Bold')
       .text(' IBILE Microfinance Bank Ltd (Investment Confirmation) stamp,', { continued: true })
       .font('Helvetica')
       .text(' this certificate is not valid. For further enquiries, kindly contact us through any of the contacts listed above.');
      

    doc.moveDown(1.5)
       .fontSize(10)
       .font('Helvetica')
       .text('Yours faithfully,', marginLeft);

    doc.moveDown(1)
       .font('Helvetica-Bold')
       .text('For: IBILE Microfinance Bank Limited.', marginLeft);

    const sigY = doc.y + 20;
    
    const signature1Path = path.join(imagesDir, 'signature1.png');
    const signature2Path = path.join(imagesDir, 'signature2.png');
    
    if (imageExists(signature1Path)) {
      try {
        doc.image(signature1Path, marginLeft, sigY, { width: 100, height: 35, fit: [100, 35] });
      } catch (err) {
        doc.fontSize(9).font('Helvetica').text('_______________________', marginLeft, sigY + 15);
      }
    } else {
      doc.fontSize(9).font('Helvetica').text('_______________________', marginLeft, sigY + 15);
    }
    
    // Signature 2 — moved to right end
    const sig2X = pageWidth - marginRight - 100; // ~395
    if (imageExists(signature2Path)) {
      try {
        doc.image(signature2Path, sig2X, sigY, { width: 100, height: 35, fit: [100, 35] });
      } catch (err) {
        doc.text('_______________________', sig2X, sigY + 15);
      }
    } else {
      doc.text('_______________________', sig2X, sigY + 15);
    }

    doc.fontSize(9)
       .font('Helvetica-Bold')
       .text('Authorized Signatory', marginLeft, sigY + 40);
    
    doc.text('Authorized Signatory', sig2X, sigY + 40);

    // doc.fontSize(8)
    //    .font('Helvetica-Bold')
    //    .text('Head, Operations', marginLeft, sigY + 54);
    
    // doc.text('Head, Finance and Strategy', 320, sigY + 54);

    // Board members footer
    const footerTextWidth = pageWidth - marginLeft - marginRight;
    doc.fontSize(7)
       .fillColor('#333333')
       .font('Helvetica')
       .text(
         'Hon. Kolawole Taiwo (Chairman), Mr. Adegboyega Kazeem (Managing Director), Mr. Gaffar Abiola Masha (Executive Director),',
         marginLeft, 745, { align: 'center', width: footerTextWidth }
       )
       .text(
         'Ms. Olayemi Oni (Director), Mr. Oluwatobiloba Lawal (Director), Princess Bola Kazeem (Director)',
         marginLeft, 757, { align: 'center', width: footerTextWidth }
       );



    // ── INVESTMENT CONFIRMATION STAMP ───────────────────────
    const stampPath = path.join(imagesDir, 'stamp.png');
    if (imageExists(stampPath)) {
      try {
        const stampW = 100;
        const stampH = 100;
        // Place stamp in the middle between sig1 (x=50, ends at 150) and sig2 (x=395)
        const stampX = Math.round((marginLeft + 100 + (pageWidth - marginRight - 100)) / 2 - stampW / 2); // ~222
        const stampY = sigY - 10; // vertically align with signatures
        doc.image(stampPath, stampX, stampY, { width: stampW, height: stampH });
      } catch (err) {
        console.log('⚠️ Could not load stamp:', err.message);
      }
    } else {
      console.log('⚠️ stamp.png not found in images/ — place it there to show on PDFs');
    }

    doc.end();

    stream.on('finish', () => {
      resolve({ filePath, fileName });
    });

    stream.on('error', reject);
  });
};

// Enhanced Maturity Reminder Email with threading support
const sendMaturityReminderEmail = async (customer, daysToMaturity) => {
  let emailType = daysToMaturity === 0 ? 'maturity_notification' : 'maturity_reminder';
  try {
    const interest = calculateInterest(customer.amount, customer.rate, customer.tenure);
    const wht = calculateWHT(interest);
    const netInterest = (parseFloat(interest) - parseFloat(wht)).toFixed(2);
    const amountPayable = (parseFloat(customer.amount) + parseFloat(netInterest)).toFixed(2);
    
    let subject, html;
    
    if (daysToMaturity === 3) {
      // 3-day reminder
      subject = 'Re: Investment in Fixed Deposit - Confirmation';
      emailType = 'maturity_reminder';
      html = `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
          <h2 style="color: #0f0f0fef;">IBILE Microfinance Bank Limited</h2>
          <h3 style="color: #F59E0B;">⏰ Fixed Deposit Maturity Reminder</h3>
          
          <p>Dear <strong>${customer.name}</strong>,</p>
          
          <p>This is to remind you that your fixed deposit will mature in <strong style="color: #F59E0B;">3 days</strong> on <strong>${new Date(customer.maturityDate).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })}</strong>.</p>
          
          <div style="background: #FEF3C7; border-left: 4px solid #F59E0B; padding: 15px; margin: 20px 0;">
            <h4 style="margin-top: 0; color: #92400E;">Investment Details</h4>
            <table style="width: 100%; border-collapse: collapse;">
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Principal Amount:</td>
                <td style="padding: 4px 0; text-align: right; font-weight: bold;">₦${parseFloat(customer.amount).toLocaleString()}</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Interest Rate:</td>
                <td style="padding: 4px 0; text-align: right;">${customer.rate}% p.a.</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Tenor:</td>
                <td style="padding: 4px 0; text-align: right;">${customer.tenure} days</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Maturity Date:</td>
                <td style="padding: 4px 0; text-align: right; font-weight: bold; color: #DC2626;">${new Date(customer.maturityDate).toLocaleDateString()}</td>
              </tr>
            </table>
          </div>
          
          <div style="background: #DBEAFE; border-left: 4px solid #3B82F6; padding: 15px; margin: 20px 0;">
            <h4 style="margin-top: 0; color: #1E40AF;">Expected Maturity Breakdown</h4>
            <table style="width: 100%; border-collapse: collapse;">
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Interest Earned:</td>
                <td style="padding: 4px 0; text-align: right;">₦${parseFloat(interest).toLocaleString()}</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Withholding Tax (10%):</td>
                <td style="padding: 4px 0; text-align: right; color: #DC2626;">-₦${parseFloat(wht).toLocaleString()}</td>
              </tr>
              <tr style="border-top: 2px solid #3B82F6;">
                <td style="padding: 8px 0; color: #1E40AF; font-weight: bold;">Net Interest:</td>
                <td style="padding: 8px 0; text-align: right; font-weight: bold; color: #059669;">₦${parseFloat(netInterest).toLocaleString()}</td>
              </tr>
              <tr style="background: #DBEAFE;">
                <td style="padding: 8px 0; color: #1E40AF; font-weight: bold;">Total Amount Payable:</td>
                <td style="padding: 8px 0; text-align: right; font-size: 18px; font-weight: bold; color: #1E40AF;">₦${parseFloat(amountPayable).toLocaleString()}</td>
              </tr>
            </table>
          </div>
          
          
          <p style="font-size: 12px; color: #6B7280; margin-top: 30px;">
            For inquiries, please contact:<br>
            📞 : 07004441444<br>
            📧 : info@ibilemfb.com
          </p>
          
          <hr style="border: none; border-top: 1px solid #E5E7EB; margin: 20px 0;">
          
          <p style="font-size: 11px; color: #9CA3AF;">
            IBILE Microfinance Bank Limited<br>
            This is an automated email. Please do not reply.
          </p>
        </div>
      `;
    } else if (daysToMaturity === 0) {
      // Maturity day notification
      subject = 'Re: Investment in Fixed Deposit - Confirmation';
      emailType = 'maturity_notification';
      html = `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
          <h2 style="color: #0f0f0fef;">IBILE Microfinance Bank Limited</h2>
          <h3 style="color: #DC2626;">🔔 Fixed Deposit Maturity Notice</h3>
          
          <p>Dear <strong>${customer.name}</strong>,</p>
          
          <p style="color: #DC2626; font-weight: bold;">Your fixed deposit has matured today!</p>
          
          <p>We are pleased to inform you that your investment has reached its maturity date.</p>
          
          <div style="background: #FEE2E2; border-left: 4px solid #DC2626; padding: 15px; margin: 20px 0;">
            <h4 style="margin-top: 0; color: #991B1B;">Investment Summary</h4>
            <table style="width: 100%; border-collapse: collapse;">
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Principal Amount:</td>
                <td style="padding: 4px 0; text-align: right;">₦${parseFloat(customer.amount).toLocaleString()}</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Interest Earned:</td>
                <td style="padding: 4px 0; text-align: right;">₦${parseFloat(interest).toLocaleString()}</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Withholding Tax (10%):</td>
                <td style="padding: 4px 0; text-align: right; color: #DC2626;">-₦${parseFloat(wht).toLocaleString()}</td>
              </tr>
              <tr style="border-top: 2px solid #DC2626;">
                <td style="padding: 8px 0; color: #991B1B; font-weight: bold;">Net Interest:</td>
                <td style="padding: 8px 0; text-align: right; font-weight: bold; color: #059669;">₦${parseFloat(netInterest).toLocaleString()}</td>
              </tr>
              <tr style="background: #DCFCE7;">
                <td style="padding: 12px 8px; color: #166534; font-weight: bold;">Total Amount Payable:</td>
                <td style="padding: 12px 8px; text-align: right; font-size: 20px; font-weight: bold; color: #059669;">₦${parseFloat(amountPayable).toLocaleString()}</td>
              </tr>
            </table>
          </div>
          
          <p style="font-size: 14px; color: #374151;">
            Your maturity proceeds will be credited to your account shortly. For immediate liquidation or rollover, please contact us.
          </p>
          
          <p style="font-size: 12px; color: #6B7280; margin-top: 30px;">
            For inquiries, please contact:<br>
            📞 : 07004441444 <br>
            📧 : info@ibilemfb.com
          </p>
          
          <hr style="border: none; border-top: 1px solid #E5E7EB; margin: 20px 0;">
          
          <p style="font-size: 11px; color: #9CA3AF;">
            IBILE Microfinance Bank Limited<br>
            This is an automated email. Please do not reply.
          </p>
        </div>
      `;
    }

    if (!subject || !html) {
      console.error(`❌ sendMaturityReminderEmail called with unsupported daysToMaturity: ${daysToMaturity}`);
      return { success: false, error: 'Invalid daysToMaturity value' };
    }

    const mailOptions = {
      from: {
        name: 'IBILE Microfinance Bank Limited',
        address: process.env.EMAIL_USER || 'ebusiness@ibilemfb.com'
      },
      to: customer.email,
      subject: subject,
      html: html
    };

    // Add email threading
    const parentMessageId = await new Promise((resolve) => {
      if (daysToMaturity === 3) {
        // 3-day reminder should reply to deposit confirmation
        db.get(
          `SELECT messageId FROM email_logs WHERE customerId = ? AND type = 'deposit_confirmation' AND status = 'sent' ORDER BY sentAt ASC LIMIT 1`,
          [customer.id],
          (err, row) => {
            if (err || !row) {
              console.log(`⚠️ No deposit confirmation found for customer ${customer.id}`);
              resolve(null);
            } else {
              console.log(`✅ Found deposit confirmation Message-ID: ${row.messageId}`);
              resolve(row.messageId);
            }
          }
        );
      } else if (daysToMaturity === 0) {
        // Maturity notification should reply to 3-day reminder if it exists
        db.get(
          `SELECT messageId FROM email_logs WHERE customerId = ? AND type = 'maturity_reminder' AND status = 'sent' ORDER BY sentAt DESC LIMIT 1`,
          [customer.id],
          (err, row) => {
            if (err || !row) {
              console.log(`⚠️ No 3-day reminder found, checking for deposit confirmation`);
              // Fallback to deposit confirmation
              db.get(
                `SELECT messageId FROM email_logs WHERE customerId = ? AND type = 'deposit_confirmation' AND status = 'sent' ORDER BY sentAt ASC LIMIT 1`,
                [customer.id],
                (err2, row2) => {
                  if (err2 || !row2) {
                    console.log(`⚠️ No deposit confirmation found for customer ${customer.id}`);
                    resolve(null);
                  } else {
                    console.log(`✅ Found deposit confirmation Message-ID: ${row2.messageId}`);
                    resolve(row2.messageId);
                  }
                }
              );
            } else {
              console.log(`✅ Found 3-day reminder Message-ID: ${row.messageId}`);
              resolve(row.messageId);
            }
          }
        );
      } else {
        resolve(null);
      }
    });

    if (parentMessageId) {
      const cleanMessageId = parentMessageId.replace(/[<>]/g, '');
      const formattedMessageId = cleanMessageId.includes('@') ? `<${cleanMessageId}>` : parentMessageId;
      
      const allMessageIds = await new Promise((resolve) => {
        db.all(
          `SELECT messageId FROM email_logs WHERE customerId = ? AND type IN ('deposit_confirmation', 'maturity_reminder', 'maturity_notification') AND status = 'sent' ORDER BY sentAt ASC`,
          [customer.id],
          (err, rows) => {
            if (err || !rows || rows.length === 0) {
              resolve([formattedMessageId]);
            } else {
              const ids = rows.map(r => {
                const clean = r.messageId.replace(/[<>]/g, '');
                return clean.includes('@') ? `<${clean}>` : r.messageId;
              });
              resolve(ids);
            }
          }
        );
      });
      
      mailOptions.headers = {
        'In-Reply-To': formattedMessageId,
        'References': allMessageIds.join(' ')
      };
      
      console.log(`📧 Threading ${emailType} email as reply to: ${formattedMessageId}`);
    }

    const info = await transporter.sendMail(mailOptions);
    console.log(`✅ ${emailType} email sent to ${customer.name} (${customer.email})`);
    
    // Log email
    const emailId = `email_${customer.id}_${emailType}_${Date.now()}`;
    db.run(
      `INSERT INTO email_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [emailId, customer.id, customer.name, customer.email, 'sent', new Date().toISOString(), emailType, null, info.messageId]
    );

    return { success: true, messageId: info.messageId };
  } catch (error) {
    console.error(`❌ Error sending ${emailType} email to ${customer.name}:`, error);
    
    // Log failed email
    const emailId = `email_${customer.id}_${emailType}_${Date.now()}`;
    db.run(
      `INSERT INTO email_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [emailId, customer.id, customer.name, customer.email, 'failed', new Date().toISOString(), emailType, null, null]
    );

    return { success: false, error: error.message };
  }
};

// Send Admin Notification Function
const sendAdminNotification = async (customer, daysToMaturity) => {
  try {
    const adminEmail = process.env.ADMIN_EMAIL || process.env.EMAIL_USER;
    
    if (!adminEmail) {
      console.log('⚠️ Admin email not configured, skipping admin notification');
      return { success: false, error: 'Admin email not configured' };
    }

    const interest = calculateInterest(customer.amount, customer.rate, customer.tenure);
    const wht = calculateWHT(interest);
    const netInterest = (parseFloat(interest) - parseFloat(wht)).toFixed(2);
    const amountPayable = (parseFloat(customer.amount) + parseFloat(netInterest)).toFixed(2);
    
    let subject, headerText, headerColor, borderColor;
    
    if (daysToMaturity === 3) {
      subject = `FD Alert: ${customer.name} - Matures in 3 Days`;
      headerText = '⏰ Fixed Deposit Maturing in 3 Days';
      headerColor = '#F59E0B';
      borderColor = '#e5e7eb';
    } else if (daysToMaturity === 0) {
      subject = `FD MATURING TODAY: ${customer.name}`;
      headerText = '🚨 FIXED DEPOSIT MATURING TODAY';
      headerColor = '#DC2626';
      borderColor = '#e5e7eb';
    }
    
    // Same email content for both notifications
    const html = `
      <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
        <h3 style="color: ${headerColor}; margin: 0 0 20px 0;">${headerText}</h3>
        
        <table style="width: 100%; border-collapse: collapse; background: #f9fafb; border: 1px solid ${borderColor};">
          <tr style="background: #374151; color: white;">
            <td colspan="2" style="padding: 12px; font-weight: bold;">CUSTOMER DETAILS</td>
          </tr>
          <tr>
            <td style="padding: 10px; width: 40%; font-weight: bold; border-bottom: 1px solid #e5e7eb;">Name:</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">${customer.name}</td>
          </tr>
          <tr>
            <td style="padding: 10px; font-weight: bold; border-bottom: 1px solid #e5e7eb;">Phone:</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">${customer.phone}</td>
          </tr>
          <tr>
            <td style="padding: 10px; font-weight: bold; border-bottom: 1px solid #e5e7eb;">Email:</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">${customer.email}</td>
          </tr>
          
          <tr style="background: #374151; color: white;">
            <td colspan="2" style="padding: 12px; font-weight: bold;">DEPOSIT INFORMATION</td>
          </tr>
          <tr>
            <td style="padding: 10px; font-weight: bold; border-bottom: 1px solid #e5e7eb;">Principal:</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">₦${parseFloat(customer.amount).toLocaleString()}</td>
          </tr>
          <tr>
            <td style="padding: 10px; font-weight: bold; border-bottom: 1px solid #e5e7eb;">Rate / Tenor:</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">${customer.rate}% p.a. / ${customer.tenure} days</td>
          </tr>
          <tr>
            <td style="padding: 10px; font-weight: bold; border-bottom: 1px solid #e5e7eb;">Maturity Date:</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb; color: #DC2626; font-weight: bold;">${new Date(customer.maturityDate).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })}</td>
          </tr>
          
          <tr style="background: #374151; color: white;">
            <td colspan="2" style="padding: 12px; font-weight: bold;">PAYMENT BREAKDOWN</td>
          </tr>
          <tr>
            <td style="padding: 10px; font-weight: bold; border-bottom: 1px solid #e5e7eb;">Interest Earned:</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb;">₦${parseFloat(interest).toLocaleString()}</td>
          </tr>
          <tr>
            <td style="padding: 10px; font-weight: bold; border-bottom: 1px solid #e5e7eb;">WHT (10%):</td>
            <td style="padding: 10px; border-bottom: 1px solid #e5e7eb; color: #DC2626;">-₦${parseFloat(wht).toLocaleString()}</td>
          </tr>
          <tr style="background: #DCFCE7;">
            <td style="padding: 12px; font-weight: bold; font-size: 16px;">TOTAL PAYABLE:</td>
            <td style="padding: 12px; font-weight: bold; font-size: 18px; color: #059669;">₦${parseFloat(amountPayable).toLocaleString()}</td>
          </tr>
        </table>
        

        
        <p style="font-size: 11px; color: #9CA3AF; margin-top: 20px;">
          Automated notification • ${new Date().toLocaleString()}
        </p>
      </div>
    `;

    const mailOptions = {
      from: {
        name: 'FD Automation System',
        address: process.env.EMAIL_USER || 'ebusiness@ibilemfb.com'
      },
      to: adminEmail,
      subject: subject,
      html: html
    };

    const info = await transporter.sendMail(mailOptions);
    console.log(`✅ Admin notification sent for ${customer.name} (${daysToMaturity === 3 ? '3-day reminder' : 'maturity day'})`);
    
    return { success: true, messageId: info.messageId };
  } catch (error) {
    console.error(`❌ Error sending admin notification:`, error);
    return { success: false, error: error.message };
  }
};

// Automatic Reinvestment Function
const processAutomaticReinvestment = async (customer) => {
  console.log(`\n🔄 Processing automatic reinvestment for ${customer.name}`);
  
  const interest = calculateInterest(customer.amount, customer.rate, customer.tenure);
  const wht = calculateWHT(interest);
  const netInterest = (parseFloat(interest) - parseFloat(wht)).toFixed(2);
  
  let newAmount;
  let reinvestmentType;
  
  if (customer.reinvestBoth === 'yes') {
    // Reinvest principal + net interest
    newAmount = (parseFloat(customer.amount) + parseFloat(netInterest)).toFixed(2);
    reinvestmentType = 'Principal + Interest';
  } else if (customer.reinvestPrincipal === 'yes') {
    // Reinvest only principal
    newAmount = customer.amount;
    reinvestmentType = 'Principal Only';
  } else {
    return; // No reinvestment needed
  }
  
  const newCustomerId = Date.now().toString();
  const newDepositDate = new Date().toISOString();
  const newMaturityAmount = calculateMaturityAmount(newAmount, customer.rate, customer.tenure);
  const newMaturityDate = calculateMaturityDate(newDepositDate, customer.tenure);
  
  const newCustomerData = {
    customerId: newCustomerId,
    name: customer.name,
    email: customer.email,
    phone: customer.phone,
    address: customer.address,
    amount: newAmount,
    tenure: customer.tenure,
    rate: customer.rate,
    maturityAmount: newMaturityAmount,
    depositDate: newDepositDate,
    maturityDate: newMaturityDate,
    productType: customer.productType || 'Fixed Deposit'
  };
  
  try {
    // Generate PDF for new deposit
    const { filePath, fileName } = await generatePDFCertificate(newCustomerData);
    
    // Create new deposit record
    await new Promise((resolve, reject) => {
      db.run(
        `INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          newCustomerId,
          customer.name,
          customer.email,
          customer.phone,
          customer.address || '',
          parseFloat(newAmount),
          parseInt(customer.tenure),
          parseFloat(customer.rate),
          parseFloat(newMaturityAmount),
          newDepositDate,
          newMaturityDate,
          'active',
          'no',
          'no',
          customer.reinvestPrincipal,
          customer.reinvestBoth,
          customer.id,                            // parentDepositId — link to parent
          'system',                               // createdBy — auto-reinvestment
          customer.productType || 'Fixed Deposit' // productType — inherited from parent
        ],
        function(err) {
          if (err) reject(err);
          else resolve();
        }
      );
    });
    
    // Update old deposit to reinvested status
    await new Promise((resolve, reject) => {
      db.run(
        `UPDATE customers SET status = 'reinvested' WHERE id = ?`,
        [customer.id],
        function(err) {
          if (err) reject(err);
          else resolve();
        }
      );
    });
    
    // Send reinvestment confirmation email
    const mailOptions = {
      from: {
        name: 'IBILE Microfinance Bank Limited',
        address: process.env.EMAIL_USER || 'ebusiness@ibilemfb.com'
      },
      to: customer.email,
      subject: 'Re: Investment in Fixed Deposit - Confirmation',
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
          <h2 style="color: #0f0f0fef;">IBILE Microfinance Bank Limited</h2>
          <h3 style="color: #DC2626;">🔔 Fixed Deposit Maturity Notice</h3>

          <p>Dear <strong>${customer.name}</strong>,</p>

          <p style="color: #DC2626; font-weight: bold;">Your fixed deposit has matured today!</p>

          <p>As per your instructions, we have <strong>automatically reinvested</strong> your deposit with the following details:</p>
          
          <div style="background: #F0FDF4; border-left: 4px solid #059669; padding: 15px; margin: 20px 0;">
            <h4 style="margin-top: 0; color: #059669;">Previous Investment</h4>
            <table style="width: 100%; border-collapse: collapse;">
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Principal:</td>
                <td style="padding: 4px 0; text-align: right;">₦${parseFloat(customer.amount).toLocaleString()}</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Interest Earned:</td>
                <td style="padding: 4px 0; text-align: right;">₦${parseFloat(interest).toLocaleString()}</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">WHT (10%):</td>
                <td style="padding: 4px 0; text-align: right;">₦${parseFloat(wht).toLocaleString()}</td>
              </tr>
              <tr>
                <td style="padding: 4px 0; color: #6B7280;">Net Interest:</td>
                <td style="padding: 4px 0; text-align: right; font-weight: bold;">₦${parseFloat(netInterest).toLocaleString()}</td>
              </tr>
            </table>
          </div>
          
          <div style="background: #EEF2FF; border-left: 4px solid #4F46E5; padding: 15px; margin: 20px 0;">
            <h4 style="margin-top: 0; color: #1E40AF;">New Investment Summary</h4>
            <table style="width: 100%; border-collapse: collapse;">
              <tr style="border-bottom: 1px solid #E5E7EB;">
                <td style="padding: 8px 0; color: #6B7280;">Reinvestment Type:</td>
                <td style="padding: 8px 0; text-align: right; font-weight: bold; color: #059669;">${reinvestmentType}</td>
              </tr>
              <tr style="border-bottom: 1px solid #E5E7EB;">
                <td style="padding: 8px 0; color: #6B7280;">New Principal:</td>
                <td style="padding: 8px 0; text-align: right; font-weight: bold;">₦${parseFloat(newAmount).toLocaleString()}</td>
              </tr>
              <tr style="border-bottom: 1px solid #E5E7EB;">
                <td style="padding: 8px 0; color: #6B7280;">Tenor:</td>
                <td style="padding: 8px 0; text-align: right; font-weight: bold;">${customer.tenure} days</td>
              </tr>
              <tr style="border-bottom: 1px solid #E5E7EB;">
                <td style="padding: 8px 0; color: #6B7280;">Interest Rate:</td>
                <td style="padding: 8px 0; text-align: right; font-weight: bold;">${customer.rate}% p.a.</td>
              </tr>
              <tr style="border-bottom: 1px solid #E5E7EB;">
                <td style="padding: 8px 0; color: #6B7280;">New Maturity Date:</td>
                <td style="padding: 8px 0; text-align: right; font-weight: bold;">${new Date(newMaturityDate).toLocaleDateString()}</td>
              </tr>
              <tr style="background: #F0FDF4;">
                <td style="padding: 12px 8px; color: #059669; font-weight: bold;">Expected Maturity Amount:</td>
                <td style="padding: 12px 8px; text-align: right; font-size: 18px; font-weight: bold; color: #059669;">₦${parseFloat(newMaturityAmount).toLocaleString()}</td>
              </tr>
            </table>
          </div>
          
          ${customer.reinvestBoth === 'no' && parseFloat(netInterest) > 0 ? `
          <div style="background: #FFFBEB; border: 1px solid #FCD34D; padding: 15px; border-radius: 8px; margin: 20px 0;">
            <p style="color: #92400E; margin: 0; font-weight: bold;">Interest Payment</p>
            <p style="color: #78350F; margin: 8px 0 0 0; font-size: 14px;">
              Your net interest of <strong>₦${parseFloat(netInterest).toLocaleString()}</strong> will be paid to your account.
            </p>
          </div>
          ` : ''}
          
          <p style="color: #059669; font-weight: bold;">📎 Your new Fixed Deposit Certificate is attached to this email.</p>
          
          <p style="font-size: 12px; color: #6B7280; margin-top: 30px;">
            For inquiries, please contact:<br>
            📞 : 07004441444<br>
            📧 : info@ibilemfb.com
          </p>
          
          <hr style="border: none; border-top: 1px solid #E5E7EB; margin: 20px 0;">
          
          <p style="font-size: 11px; color: #9CA3AF;">
            IBILE Microfinance Bank Limited<br>
            This is an automated email. Please do not reply.
          </p>
        </div>
      `,
      attachments: [
        {
          filename: `Fixed_Deposit_Certificate_Reinvested_${customer.name.replace(/\s+/g, '_')}.pdf`,
          path: filePath,
          contentType: 'application/pdf'
        }
      ]
    };
    
    // Get parent message ID for threading - reply to the most recent email in the thread
    const parentMessageId = await new Promise((resolve) => {
      // First check if there's a 3-day reminder
      db.get(
        `SELECT messageId FROM email_logs WHERE customerId = ? AND type = 'maturity_reminder' AND status = 'sent' ORDER BY sentAt DESC LIMIT 1`,
        [customer.id],
        (err, row) => {
          if (err || !row) {
            console.log(`⚠️ No 3-day reminder found, checking for deposit confirmation`);
            // Fallback to deposit confirmation if no reminder exists
            db.get(
              `SELECT messageId FROM email_logs WHERE customerId = ? AND type = 'deposit_confirmation' AND status = 'sent' ORDER BY sentAt ASC LIMIT 1`,
              [customer.id],
              (err2, row2) => {
                if (err2 || !row2) {
                  console.log(`⚠️ No deposit confirmation found for customer ${customer.id}`);
                  resolve(null);
                } else {
                  console.log(`✅ Found deposit confirmation Message-ID: ${row2.messageId}`);
                  resolve(row2.messageId);
                }
              }
            );
          } else {
            console.log(`✅ Found 3-day reminder Message-ID: ${row.messageId}`);
            resolve(row.messageId);
          }
        }
      );
    });
    
    if (parentMessageId) {
      // Clean and format the parent Message-ID
      const cleanMessageId = parentMessageId.replace(/[<>]/g, '');
      const formattedMessageId = cleanMessageId.includes('@') ? `<${cleanMessageId}>` : parentMessageId;
      
      // Get all previous message IDs in the thread
      const allMessageIds = await new Promise((resolve) => {
        db.all(
          `SELECT messageId FROM email_logs WHERE customerId = ? AND type IN ('deposit_confirmation', 'maturity_reminder', 'maturity_notification') AND status = 'sent' ORDER BY sentAt ASC`,
          [customer.id],
          (err, rows) => {
            if (err || !rows || rows.length === 0) {
              resolve([formattedMessageId]);
            } else {
              const ids = rows.map(r => {
                const clean = r.messageId.replace(/[<>]/g, '');
                return clean.includes('@') ? `<${clean}>` : r.messageId;
              });
              resolve(ids);
            }
          }
        );
      });
      
      mailOptions.headers = {
        'In-Reply-To': formattedMessageId,
        'References': allMessageIds.join(' ')
      };
      
      console.log(`📧 Threading reinvestment email as reply to: ${formattedMessageId}`);
      console.log(`🔗 Full thread references: ${allMessageIds.join(' ')}`);
    } else {
      console.log('⚠️  No parent Message-ID found - reinvestment email will not be threaded');
    }
    
    const info = await transporter.sendMail(mailOptions);
    console.log(`✅ Reinvestment email sent to ${customer.name} (${customer.email})`);
    
    // Log email
    const emailId = `email_${newCustomerId}_reinvestment_${Date.now()}`;
    db.run(
      `INSERT INTO email_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [emailId, newCustomerId, customer.name, customer.email, 'sent', new Date().toISOString(), 'maturity_notification_reinvestment', filePath, info.messageId]
    );
    
    console.log(`✅ Automatic reinvestment completed for ${customer.name}`);
    console.log(`   Previous amount: ₦${parseFloat(customer.amount).toLocaleString()}`);
    console.log(`   New amount: ₦${parseFloat(newAmount).toLocaleString()}`);
    console.log(`   Type: ${reinvestmentType}`);
    
  } catch (error) {
    console.error(`❌ Error processing automatic reinvestment for ${customer.name}:`, error);
    
    // Log failed reinvestment
    const emailId = `email_${newCustomerId}_reinvestment_${Date.now()}`;
    db.run(
      `INSERT INTO email_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [emailId, customer.id, customer.name, customer.email, 'failed', new Date().toISOString(), 'reinvestment_confirmation', null, null]
    );
  }
};

// Check for maturity reminders - runs automatically
const checkMaturityReminders = () => {
  const now = new Date();
  console.log(`\n🕐 Checking maturity reminders at ${now.toLocaleString()}`);
  
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  const threeDaysFromNow = new Date(today);
  threeDaysFromNow.setDate(today.getDate() + 3);

  db.all(
    `SELECT * FROM customers WHERE status = 'active'`,
    [],
    (err, customers) => {
      if (err) {
        console.error('Error checking maturity reminders:', err);
        return;
      }

      console.log(`   Found ${customers.length} active customers`);
      let remindersToSend = 0;
      let notificationsToSend = 0;

      customers.forEach(customer => {
        const maturityDate = new Date(customer.maturityDate);
        maturityDate.setHours(0, 0, 0, 0);

        const daysToMaturity = Math.ceil((maturityDate - today) / (1000 * 60 * 60 * 24));

        // Send reminder 3 days before maturity
        if (daysToMaturity === 3 && customer.reminderSent === 'no') {
          console.log(`   📩 Sending 3-day reminder to ${customer.name} (${customer.email})`);
          remindersToSend++;
          sendMaturityReminderEmail(customer, 3).then(result => {
            if (result.success) {
              db.run(`UPDATE customers SET reminderSent = 'yes' WHERE id = ?`, [customer.id], (err) => {
                if (err) {
                  console.error(`   ❌ Failed to update reminderSent for ${customer.name}:`, err);
                } else {
                  console.log(`   ✅ Updated reminderSent flag for ${customer.name}`);
                }
              });
              // Send admin notification
              sendAdminNotification(customer, 3).catch(err => {
                console.error(`   ⚠️ Failed to send admin notification:`, err);
              });
            }
          });
        }

        // Send notification on maturity day AND process reinvestment
        if (daysToMaturity === 0 && customer.maturityEmailSent === 'no') {
          // Check if automatic reinvestment is configured
          if (customer.reinvestPrincipal === 'yes' || customer.reinvestBoth === 'yes') {
            console.log(`   🔄 Processing automatic reinvestment for ${customer.name} (${customer.email})`);
            notificationsToSend++;
            // Skip regular maturity email, only send reinvestment confirmation
            db.run(`UPDATE customers SET maturityEmailSent = 'yes' WHERE id = ?`, [customer.id], async (err) => {
              if (err) {
                console.error(`   ❌ Failed to update maturityEmailSent for ${customer.name}:`, err);
              } else {
                console.log(`   ✅ Updated maturityEmailSent flag for ${customer.name}`);
                await processAutomaticReinvestment(customer);
                // Send admin notification about maturity (even though it's being reinvested)
                sendAdminNotification(customer, 0).catch(err => {
                  console.error(`   ⚠️ Failed to send admin notification:`, err);
                });
              }
            });
          } else {
            // No reinvestment configured, send regular maturity notification
            console.log(`   🔔 Sending maturity notification to ${customer.name} (${customer.email})`);
            notificationsToSend++;
            sendMaturityReminderEmail(customer, 0).then(result => {
              if (result.success) {
                db.run(`UPDATE customers SET maturityEmailSent = 'yes', status = 'matured' WHERE id = ?`, [customer.id], (err) => {
                  if (err) {
                    console.error(`   ❌ Failed to update maturityEmailSent for ${customer.name}:`, err);
                  } else {
                    console.log(`   ✅ Updated maturityEmailSent flag and status to 'matured' for ${customer.name}`);
                  }
                });
                // Send admin notification
                sendAdminNotification(customer, 0).catch(err => {
                  console.error(`   ⚠️ Failed to send admin notification:`, err);
                });
              }
            });
          }
        }
      });

      if (remindersToSend === 0 && notificationsToSend === 0) {
        console.log(`   ✅ No reminders or notifications to send at this time`);
      } else {
        console.log(`   📤 Queued ${remindersToSend} reminder(s) and ${notificationsToSend} notification(s)`);
      }
    }
  );
};

// Run maturity check every 30 minutes (1800000 ms)
setInterval(checkMaturityReminders, 30 * 60 * 1000);

// ── PDF Cleanup: delete PDFs older than 365 days, runs once daily ──
const cleanOldPDFs = () => {
  const cutoff = Date.now() - (365 * 24 * 60 * 60 * 1000);
  fs.readdir(pdfDir, (err, files) => {
    if (err || !files) return;
    let removed = 0;
    files.forEach(file => {
      const filePath = path.join(pdfDir, file);
      fs.stat(filePath, (err, stats) => {
        if (err) return;
        if (stats.mtimeMs < cutoff) {
          fs.unlink(filePath, (err) => { if (!err) removed++; });
        }
      });
    });
  });
};
setInterval(cleanOldPDFs, 24 * 60 * 60 * 1000); // every 24 hours
cleanOldPDFs(); // run once on startup too

// ── Session cleanup: delete expired sessions once per hour ──
setInterval(() => {
  db.run('DELETE FROM sessions WHERE expiresAt < ?', [Date.now()]);
}, 60 * 60 * 1000);
// Run immediately on startup (after 5 seconds to allow server to fully initialize)
console.log('🚀 Starting initial maturity check in 5 seconds...');
setTimeout(checkMaturityReminders, 5000);

// 1. Create Deposit & Send Email with PDF — with input validation
app.post('/api/deposits', requireAuth, async (req, res) => {
  try {
    const { name, email, phone, address, amount, maturityDate, rate, depositDate, reinvestPrincipal, reinvestBoth, productType } = req.body;

    // INPUT VALIDATION
    // Think of this as a teller double-checking your deposit slip before processing.
    if (!name || !email || !phone || !amount || !depositDate || !maturityDate) {
      return res.status(400).json({ success: false, error: 'Missing required fields: name, email, phone, amount, depositDate and maturityDate are required' });
    }

    // Validate name — letters, spaces, hyphens only; max 100 chars
    if (typeof name !== 'string' || name.trim().length < 2 || name.length > 100) {
      return res.status(400).json({ success: false, error: 'Name must be between 2 and 100 characters' });
    }

    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res.status(400).json({ success: false, error: 'Invalid email address' });
    }

    // Validate amount — must be a positive number
    const parsedAmount = parseFloat(amount);
    if (isNaN(parsedAmount) || parsedAmount <= 0 || parsedAmount > 1_000_000_000) {
      return res.status(400).json({ success: false, error: 'Amount must be a positive number (max 1 billion)' });
    }

    // Validate rate — between 0 and 100
    const parsedRate = parseFloat(rate);
    if (isNaN(parsedRate) || parsedRate < 0 || parsedRate > 100) {
      return res.status(400).json({ success: false, error: 'Rate must be between 0 and 100' });
    }

    // Validate dates
    const depositDateObj  = new Date(depositDate);
    const maturityDateObj = new Date(maturityDate);
    if (isNaN(depositDateObj.getTime()) || isNaN(maturityDateObj.getTime())) {
      return res.status(400).json({ success: false, error: 'Invalid date format' });
    }
    if (maturityDateObj <= depositDateObj) {
      return res.status(400).json({ success: false, error: 'Maturity date must be after deposit date' });
    }

    const tenure = Math.round((maturityDateObj - depositDateObj) / (1000 * 60 * 60 * 24));

    // Check for duplicate submission (prevent accidental double-clicks)
    const submissionKey = `${email}-${amount}-${depositDate}`;
    const now = Date.now();
    
    if (recentSubmissions.has(submissionKey)) {
      const lastSubmission = recentSubmissions.get(submissionKey);
      if (now - lastSubmission < 30000) { // 30 seconds
        console.log(`⚠️  Duplicate submission detected for ${email}`);
        return res.status(429).json({ 
          success: false, 
          error: 'Duplicate submission detected. Please wait before submitting again.' 
        });
      }
    }
    
    // Record this submission
    recentSubmissions.set(submissionKey, now);
    
    // Clean up old entries periodically (10% chance on each request)
    if (Math.random() < 0.1) {
      for (let [key, timestamp] of recentSubmissions.entries()) {
        if (now - timestamp > 60000) { // Remove entries older than 1 minute
          recentSubmissions.delete(key);
        }
      }
    }

    const customerId = Date.now().toString();
    const maturityAmount = calculateMaturityAmount(amount, rate, tenure);
    // maturityDate comes directly from client; tenure is derived in days above
    const createdByUser = req.user.username;

    const customerData = {
      customerId,
      name,
      email,
      phone,
      address: address || 'Not provided',
      amount,
      tenure,
      rate,
      maturityAmount,
      depositDate,
      maturityDate,
      productType: productType || 'Fixed Deposit'
    };

    const { filePath, fileName } = await generatePDFCertificate(customerData);

    db.run(
      `INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        customerId, name, email, phone, address || '', parseFloat(amount), 
        parseInt(tenure), parseFloat(rate), parseFloat(maturityAmount), 
        depositDate, maturityDate, 'active', 'no', 'no',
        reinvestPrincipal === true ? 'yes' : 'no',
        reinvestBoth === true ? 'yes' : 'no',
        null, createdByUser,
        productType || 'Fixed Deposit'
      ],
      async (err) => {
        if (err) {
          return res.status(500).json({ success: false, error: 'Database error: ' + err.message });
        }
        logAudit(req.user.id, req.user.username, 'CREATE_DEPOSIT', { customerId, customerName: name, amount, tenure }, req.ip);

        const mailOptions = {
          from: {
            name: 'IBILE Microfinance Bank Limited',
            address: process.env.EMAIL_USER || 'ebusiness@ibilemfb.com'
          },
          to: email,
          subject: `Investment in Fixed Deposit - Confirmation`,
          html: `
            <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
              <h2 style="color: #0f0f0fef;">IBILE Microfinance Bank Limited</h2>
              <h3 style="color: #374151;">Investment in Fixed Deposit</h3>
              
              <p>Dear <strong>${name}</strong>,</p>
              
              <p>We hereby confirm your investment with the bank. Please find attached your official Fixed Deposit Certificate.</p>
              
              <div style="background: #F3F4F6; padding: 20px; border-radius: 8px; margin: 20px 0;">
                <h4 style="margin-top: 0; color: #1E40AF;">Investment Summary</h4>
                <table style="width: 100%; border-collapse: collapse;">
                  <tr style="border-bottom: 1px solid #E5E7EB;">
                    <td style="padding: 8px 0; color: #6B7280;">Amount:</td>
                    <td style="padding: 8px 0; text-align: right; font-weight: bold;">₦${parseFloat(amount).toLocaleString()}</td>
                  </tr>
                  <tr style="border-bottom: 1px solid #E5E7EB;">
                    <td style="padding: 8px 0; color: #6B7280;">Tenor:</td>
                    <td style="padding: 8px 0; text-align: right; font-weight: bold;">${tenure} days</td>
                  </tr>
                  <tr style="border-bottom: 1px solid #E5E7EB;">
                    <td style="padding: 8px 0; color: #6B7280;">Interest Rate:</td>
                    <td style="padding: 8px 0; text-align: right; font-weight: bold;">${rate}% p.a.</td>
                  </tr>
                  <tr>
                    <td style="padding: 8px 0; color: #6B7280;">Maturity Date:</td>
                    <td style="padding: 8px 0; text-align: right; font-weight: bold;">${new Date(maturityDate).toLocaleDateString()}</td>
                  </tr>
                  ${reinvestPrincipal === true ? `
                  <tr>
                    <td colspan="2" style="padding: 12px 0; color: #059669; font-weight: bold;">
                      ✓ Automatic Reinvestment: Principal Only
                    </td>
                  </tr>
                  ` : ''}
                  ${reinvestBoth === true ? `
                  <tr>
                    <td colspan="2" style="padding: 12px 0; color: #059669; font-weight: bold;">
                      ✓ Automatic Reinvestment: Principal + Interest
                    </td>
                  </tr>
                  ` : ''}
                </table>
              </div>
              
              <p style="color: #059669; font-weight: bold;">📎 Your official certificate is attached to this email.</p>
              
              <hr style="border: none; border-top: 1px solid #E5E7EB; margin: 20px 0;">
              
              <p style="font-size: 11px; color: #9CA3AF;">
                IBILE Microfinance Bank Limited<br>
                This is an automated email. Please do not reply.
              </p>
            </div>
          `,
          attachments: [{
            filename: `Fixed_Deposit_Certificate_${name.replace(/\s+/g, '_')}.pdf`,
            path: filePath,
            contentType: 'application/pdf'
          }]
        };

        try {
          const info = await transporter.sendMail(mailOptions);
          const emailId = `email_${customerId}`;
          db.run(
            `INSERT INTO email_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [emailId, customerId, name, email, 'sent', new Date().toISOString(), 'deposit_confirmation', filePath, info.messageId]
          );

          res.json({
            success: true,
            customerId,
            message: 'Deposit created and email sent successfully',
            emailId: info.messageId,
            pdfGenerated: true
          });
        } catch (emailError) {
          const emailId = `email_${customerId}`;
          db.run(
            `INSERT INTO email_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [emailId, customerId, name, email, 'failed', new Date().toISOString(), 'deposit_confirmation', filePath, null]
          );

          res.json({
            success: true,
            customerId,
            message: 'Deposit created but email failed',
            emailError: emailError.message,
            pdfGenerated: true
          });
        }
      }
    );
  } catch (error) {
    res.status(500).json({ success: false, error: 'Server error: ' + error.message });
  }
});

app.get('/api/customers', requireAuth, (req, res) => {
  const { query } = req.query;
  if (query) {
    db.all(
      `SELECT * FROM customers WHERE name LIKE ? OR email LIKE ? OR phone LIKE ? OR id LIKE ? ORDER BY depositDate DESC`,
      [`%${query}%`, `%${query}%`, `%${query}%`, `%${query}%`],
      (err, rows) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json(rows);
      }
    );
  } else {
    db.all('SELECT * FROM customers ORDER BY depositDate DESC', (err, rows) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      res.json(rows);
    });
  }
});

app.get('/api/emails', requireAuth, (req, res) => {
  db.all('SELECT * FROM email_logs ORDER BY sentAt DESC', (err, rows) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    res.json(rows);
  });
});

app.get('/api/stats', requireAuth, (req, res) => {
  db.get(
    `SELECT 
      COUNT(*) as totalCustomers, 
      SUM(CASE WHEN status = 'active' THEN amount ELSE 0 END) as totalDeposits, 
      (SELECT COUNT(*) FROM email_logs WHERE status = 'sent') as totalEmails 
     FROM customers WHERE status = 'active'`,
    (err, row) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      res.json(row);
    }
  );
});

app.get('/api/download/:customerId', requireAuth, (req, res) => {
  const { customerId } = req.params;
  db.get('SELECT * FROM email_logs WHERE customerId = ?', [customerId], (err, log) => {
    if (err || !log || !log.pdfPath) {
      return res.status(404).json({ error: 'PDF not found' });
    }
    res.download(log.pdfPath);
  });
});

// ── Liquidate a deposit ──────────────────────────────────────
app.post('/api/deposits/:customerId/liquidate', requireAuth, (req, res) => {
  const { customerId } = req.params;

  db.get('SELECT * FROM customers WHERE id = ?', [customerId], (err, customer) => {
    if (err || !customer) {
      return res.status(404).json({ error: 'Deposit not found' });
    }
    if (customer.status !== 'active') {
      return res.status(400).json({ error: `Cannot liquidate — deposit is already "${customer.status}"` });
    }

    // Mark as liquidated AND set reminder/maturity flags to 'yes' so the
    // checkMaturityReminders loop skips it entirely
    db.run(
      `UPDATE customers 
       SET status = 'liquidated', reminderSent = 'yes', maturityEmailSent = 'yes',
           reinvestPrincipal = 'no', reinvestBoth = 'no'
       WHERE id = ?`,
      [customerId],
      function(updateErr) {
        if (updateErr) return res.status(500).json({ error: 'Database error' });

        logAudit(
          req.user.id,
          req.user.username,
          'LIQUIDATE_DEPOSIT',
          {
            customerId,
            customerName: customer.name,
            amount: customer.amount,
            maturityDate: customer.maturityDate
          },
          req.ip
        );

        console.log(`🔴 Deposit liquidated: ${customer.name} (ID: ${customerId}) by ${req.user.username}`);
        res.json({ success: true, message: `Deposit for ${customer.name} has been liquidated.` });
      }
    );
  });
});


// ── Delete a deposit (admin only) ────────────────────────────
app.delete('/api/deposits/:customerId', requireAuth, requireAdmin, (req, res) => {
  const { customerId } = req.params;

  db.get('SELECT * FROM customers WHERE id = ?', [customerId], (err, customer) => {
    if (err || !customer) {
      return res.status(404).json({ error: 'Deposit not found' });
    }

    db.run('DELETE FROM customers WHERE id = ?', [customerId], function(deleteErr) {
      if (deleteErr) return res.status(500).json({ error: 'Database error' });

      // Also delete associated email logs
      db.run('DELETE FROM email_logs WHERE customerId = ?', [customerId]);

      logAudit(
        req.user.id,
        req.user.username,
        'DELETE_DEPOSIT',
        {
          customerId,
          customerName: customer.name,
          amount: customer.amount,
          depositDate: customer.depositDate,
          status: customer.status
        },
        req.ip
      );

      console.log(`🗑️ Deposit deleted: ${customer.name} (ID: ${customerId}) by ${req.user.username}`);
      res.json({ success: true, message: `Deposit for ${customer.name} has been permanently deleted.` });
    });
  });
});

// ============================================================
// FEATURE 1: EXCEL EXPORT WITH FILTERS
// ============================================================
app.get('/api/export/customers', requireAuth, (req, res) => {
  const { dateFrom, dateTo, name, status } = req.query;

  let sql = `SELECT c.*, c.createdBy FROM customers c WHERE 1=1`;
  const params = [];

  if (name) {
    sql += ` AND c.name LIKE ?`;
    params.push(`%${name}%`);
  }
  if (status) {
    sql += ` AND c.status = ?`;
    params.push(status);
  }
  if (dateFrom) {
    sql += ` AND DATE(c.depositDate) >= ?`;
    params.push(dateFrom);
  }
  if (dateTo) {
    sql += ` AND DATE(c.depositDate) <= ?`;
    params.push(dateTo);
  }

  sql += ` ORDER BY c.depositDate DESC`;

  db.all(sql, params, (err, rows) => {
    if (err) return res.status(500).json({ error: 'Database error' });

    // Build CSV
    const headers = ['ID','Name','Email','Phone','Address','Amount (₦)','Tenure (Days)','Rate (%)','Maturity Amount (₦)','Deposit Date','Maturity Date','Status','Product Type','Reinvest Principal','Reinvest Both','Logged By'];
    const csvRows = [headers.join(',')];

    rows.forEach(r => {
      const row = [
        r.id,
        `"${(r.name || '').replace(/"/g, '""')}"`,
        `"${(r.email || '').replace(/"/g, '""')}"`,
        `"${(r.phone || '').replace(/"/g, '""')}"`,
        `"${(r.address || '').replace(/"/g, '""')}"`,
        parseFloat(r.amount || 0).toFixed(2),
        r.tenure,
        r.rate,
        parseFloat(r.maturityAmount || 0).toFixed(2),
        r.depositDate ? new Date(r.depositDate).toLocaleDateString('en-GB') : '',
        r.maturityDate ? new Date(r.maturityDate).toLocaleDateString('en-GB') : '',
        r.status,
        `"${(r.productType || 'Fixed Deposit').replace(/"/g, '""')}"`,
        r.reinvestPrincipal,
        r.reinvestBoth,
        `"${(r.createdBy || 'N/A').replace(/"/g, '""')}"`
      ];
      csvRows.push(row.join(','));
    });

    const csv = csvRows.join('\n');
    const filename = `IBILE_Deposits_Export_${new Date().toISOString().split('T')[0]}.csv`;

    logAudit(req.user.id, req.user.username, 'EXPORT_DATA', { filters: req.query, rowCount: rows.length }, req.ip);

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(csv);
  });
});

// ============================================================
// FEATURE 2: AUDIT LOG ENDPOINT
// ============================================================
app.get('/api/audit-logs', requireAuth, requireAdmin, (req, res) => {
  db.all(
    `SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 200`,
    (err, rows) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      res.json(rows);
    }
  );
});

// ============================================================
// FEATURE 3: INVITE USER (email-based onboarding)
// ============================================================
app.post('/api/admin/invite-user', requireAuth, requireAdmin, async (req, res) => {
  const { name, email, role } = req.body;

  if (!name || !email) {
    return res.status(400).json({ error: 'Name and email are required' });
  }
  if (!['admin', 'user'].includes(role)) {
    return res.status(400).json({ error: 'Invalid role' });
  }

  // Check email isn't already used
  db.get('SELECT id FROM users WHERE email = ?', [email], async (err, existing) => {
    if (existing) {
      return res.status(400).json({ error: 'A user with this email already exists' });
    }

    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString(); // 48 hours

    db.run(
      `INSERT INTO invite_tokens (token, email, name, role, createdBy, createdAt, expiresAt) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [token, email, name, role, req.user.id, new Date().toISOString(), expiresAt],
      async (err) => {
        if (err) return res.status(500).json({ error: 'Database error' });

        const setPasswordUrl = `${process.env.APP_URL || 'http://localhost:3001'}/set-password.html?token=${token}`;

        const html = `
          <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
            <h2 style="color: #1e293b;">IBILE Microfinance Bank</h2>
            <h3 style="color: #4f46e5;">You've been invited!</h3>
            <p>Hello <strong>${name}</strong>,</p>
            <p>An admin has created an account for you on the IBILE Fixed Deposit System.</p>
            <p>Click the button below to set your password and get started. This link expires in <strong>48 hours</strong>.</p>
            <div style="text-align:center; margin: 30px 0;">
              <a href="${setPasswordUrl}" style="background:#4f46e5;color:white;padding:14px 28px;border-radius:8px;text-decoration:none;font-weight:bold;font-size:16px;">
                Set My Password
              </a>
            </div>
            <p style="font-size:12px;color:#9ca3af;">If you didn't expect this email, you can safely ignore it.</p>
            <hr style="border:none;border-top:1px solid #e5e7eb;margin:20px 0;">
            <p style="font-size:11px;color:#9ca3af;">IBILE Microfinance Bank Limited — Automated System</p>
          </div>
        `;

        try {
          await transporter.sendMail({
            from: { name: 'IBILE MFB System', address: process.env.EMAIL_USER },
            to: email,
            subject: 'Your IBILE MFB account invitation',
            html
          });

          logAudit(req.user.id, req.user.username, 'INVITE_USER', { invitedEmail: email, role }, req.ip);
          res.json({ success: true, message: `Invitation sent to ${email}` });
        } catch (emailErr) {
          res.status(500).json({ error: 'User invite saved but email failed: ' + emailErr.message });
        }
      }
    );
  });
});

// Set password page (the page users land on from invite email)
app.get('/set-password.html', (req, res) => {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Set Your Password - IBILE MFB</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-gradient-to-br from-blue-50 to-indigo-100 min-h-screen flex items-center justify-center p-4">
  <div class="bg-white rounded-2xl shadow-2xl p-8 w-full max-w-md">
    <div class="text-center mb-8">
      <h1 class="text-2xl font-bold text-gray-800">IBILE Microfinance Bank</h1>
      <p class="text-gray-600 mt-1">Create your password</p>
    </div>
    <div id="form-area">
      <div class="space-y-4">
        <div>
          <label class="block text-sm font-medium text-gray-700 mb-1">New Password</label>
          <input type="password" id="password" placeholder="Uppercase, lowercase, number & special character"
            class="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-indigo-500 focus:outline-none">
        </div>
        <div>
          <label class="block text-sm font-medium text-gray-700 mb-1">Confirm Password</label>
          <input type="password" id="confirm" placeholder="Repeat your password"
            class="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-indigo-500 focus:outline-none">
        </div>
        <div id="msg" class="text-sm text-red-600 hidden"></div>
        <button onclick="setPassword()" class="w-full bg-indigo-600 text-white py-3 rounded-lg font-semibold hover:bg-indigo-700 transition-colors">
          Set Password & Login
        </button>
      </div>
    </div>
  </div>
  <script>
    // Read token ONCE on page load — prevents losing it on redirect
    const TOKEN = new URLSearchParams(window.location.search).get('token');

    window.addEventListener('DOMContentLoaded', () => {
      if (!TOKEN) {
        document.getElementById('form-area').innerHTML =
          '<div style="text-align:center;color:#dc2626;font-weight:500">' +
          '⚠️ This link is invalid or incomplete.<br>Please ask an admin to send a new invitation.' +
          '</div>';
      }
    });

    async function setPassword() {
      const token = TOKEN;
      const password = document.getElementById('password').value;
      const confirm = document.getElementById('confirm').value;
      const msg = document.getElementById('msg');
      msg.classList.add('hidden');
      if (!token) {
        msg.textContent = 'Invite link is missing the token. Please use the original link from your email.';
        msg.classList.remove('hidden');
        return;
      }
      if (!password) { msg.textContent = 'Password is required.'; msg.classList.remove('hidden'); return; }
      if (!/[A-Z]/.test(password)) { msg.textContent = 'Password must contain at least one uppercase letter.'; msg.classList.remove('hidden'); return; }
      if (!/[a-z]/.test(password)) { msg.textContent = 'Password must contain at least one lowercase letter.'; msg.classList.remove('hidden'); return; }
      if (!/[0-9]/.test(password)) { msg.textContent = 'Password must contain at least one number.'; msg.classList.remove('hidden'); return; }
      if (!/[^A-Za-z0-9]/.test(password)) { msg.textContent = 'Password must contain at least one special character (e.g. @, #, $, !).'; msg.classList.remove('hidden'); return; }
      if (password !== confirm) { msg.textContent = 'Passwords do not match.'; msg.classList.remove('hidden'); return; }
      const res = await fetch(window.location.origin + '/api/auth/set-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, password })
      });
      const data = await res.json();
      if (res.ok) {
        document.getElementById('form-area').innerHTML = '<div class="text-center"><div class="text-5xl mb-4">✅</div><h2 class="text-xl font-bold text-gray-800">Password Set!</h2><p class="text-gray-600 mt-2">Your account is ready. <a href="/" class="text-indigo-600 font-medium">Click here to login</a>.</p></div>';
      } else {
        msg.textContent = data.error || 'Something went wrong.'; msg.classList.remove('hidden');
      }
    }
  </script>
</body>
</html>`;
  res.send(html);
});

// Set password API endpoint — now uses bcrypt + strong password validation
app.post('/api/auth/set-password', (req, res) => {
  const { token, password } = req.body;

  if (!token) {
    return res.status(400).json({ error: 'Valid token required' });
  }

  db.get(`SELECT * FROM invite_tokens WHERE token = ? AND usedAt IS NULL`, [token], async (err, invite) => {
    if (err) {
      console.error('❌ set-password DB error:', err.message);
      return res.status(400).json({ error: 'Invalid or expired invite link' });
    }
    if (!invite) {
      console.warn(`⚠️  set-password: token not found or already used — token[:16]=${token ? token.substring(0,16) : 'null'}...`);
      return res.status(400).json({ error: 'Invalid or expired invite link' });
    }
    if (new Date(invite.expiresAt) < new Date()) {
      console.warn(`⚠️  set-password: token expired for ${invite.email} at ${invite.expiresAt}`);
      return res.status(400).json({ error: 'This link has expired. Ask an admin to send a new one.' });
    }

    const strengthError = validatePasswordStrength(password);
    if (strengthError) return res.status(400).json({ error: strengthError });

    const hashedPassword = await hashPassword(password);

    db.get('SELECT * FROM users WHERE email = ?', [invite.email], async (err, existingUser) => {
      if (existingUser) {
        db.run('UPDATE users SET password = ?, passwordFormat = \'bcrypt\', mustChangePassword = 0 WHERE email = ?', [hashedPassword, invite.email], (err) => {
          if (err) return res.status(500).json({ error: 'Could not update password.' });
          db.run(`UPDATE invite_tokens SET usedAt = ? WHERE token = ?`, [new Date().toISOString(), token]);
          logAudit(existingUser.id, existingUser.username, 'PASSWORD_RESET_VIA_LINK', { email: invite.email }, null);
          res.json({ success: true, message: 'Password updated! You can now log in.', username: existingUser.username });
        });
      } else {
        const userId = 'user_' + Date.now();
        const nameParts = invite.name.trim().toLowerCase().split(/[\s\u00A0]+/);
        const firstName = nameParts[0].replace(/[^a-z0-9]/g, '');
        const lastName = nameParts.length > 1 ? nameParts[nameParts.length - 1].replace(/[^a-z0-9]/g, '') : '';
        const baseUsername = lastName ? firstName + '.' + lastName : firstName;
        const existingUsers = await new Promise(resolve => {
          db.all('SELECT username FROM users WHERE username LIKE ?', [baseUsername + '%'], (err, rows) => resolve(rows || []));
        });
        const takenNames = new Set(existingUsers.map(r => r.username));
        let username = baseUsername;
        let counter = 2;
        while (takenNames.has(username)) { username = baseUsername + counter++; }

        db.run(
          `INSERT INTO users (id, username, password, passwordFormat, email, role, createdAt, createdBy, mustChangePassword) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [userId, username, hashedPassword, 'bcrypt', invite.email, invite.role, new Date().toISOString(), invite.createdBy, 0],
          (err) => {
            if (err) return res.status(500).json({ error: 'Could not create account. The email may already be registered.' });
            db.run(`UPDATE invite_tokens SET usedAt = ? WHERE token = ?`, [new Date().toISOString(), token]);
            logAudit(userId, username, 'ACCOUNT_CREATED_VIA_INVITE', { email: invite.email }, null);
            res.json({ success: true, message: 'Account created! You can now log in.', username });
          }
        );
      }
    });
  });
});

app.listen(PORT, () => {
  console.log(`Server started on port ${PORT} | PID ${process.pid} | Node ${process.version} | ENV: ${process.env.NODE_ENV || 'development'}`);
  console.log(`Log files location: ${logsDir}`);
  console.log(`
╔════════════════════════════════════════════════════╗
║                                                    ║
║   🏦 IBILE Microfinance Bank - FD Automation       ║
║                                                    ║
║   ✅ Server running on: http://localhost:${PORT}     ║
║   ✅ Database: Connected                           ║
║   ✅ Authentication: Enabled                       ║
║   ${process.env.EMAIL_USER ? '✅' : '⚠️ '} Email: ${process.env.EMAIL_USER ? 'Configured' : 'NOT CONFIGURED'}                     ║
║   ✅ PDF Generation: Ready                         ║
║   ✅ Maturity Reminders: Active                    ║
║   ✅ Auto-Reinvestment: Enabled                    ║
║   ✅ Email Threading: Enabled                      ║
╚════════════════════════════════════════════════════╝
  `);
  
  const logoPath = path.join(imagesDir, 'logo.png');
  const sig1Path = path.join(imagesDir, 'signature1.png');
  const sig2Path = path.join(imagesDir, 'signature2.png');
  
  console.log('\n🖼️ Image Status:');
  console.log(`   Logo: ${imageExists(logoPath) ? '✅ Found' : '❌ Missing (logo.png)'}`);
  console.log(`   Signature 1: ${imageExists(sig1Path) ? '✅ Found' : '❌ Missing (signature1.png)'}`);
  console.log(`   Signature 2: ${imageExists(sig2Path) ? '✅ Found' : '❌ Missing (signature2.png)'}`);
  
  if (!imageExists(logoPath) || !imageExists(sig1Path) || !imageExists(sig2Path)) {
    console.log('\n⚠️  Add these images to ./images/:');
    if (!imageExists(logoPath)) console.log('   - logo.png');
    if (!imageExists(sig1Path)) console.log('   - signature1.png');
    if (!imageExists(sig2Path)) console.log('   - signature2.png');
  }
  
  if (!process.env.EMAIL_USER || process.env.EMAIL_USER === 'ebusiness@ibilemfb.com') {
    console.log('\n⚠️  EMAIL SETUP REQUIRED:');
  }
  
  console.log('\n📧 Maturity reminder system is active!');
  console.log('   • 3-day reminder emails will be sent automatically');
  console.log('   • Maturity day notifications will be sent automatically');
  console.log('   • Automatic reinvestment for configured customers');
  console.log('   • Email threading: Deposit → 3-day reminder → Maturity notification');
  console.log('   • Checks run every 30 minutes\n');
  

});