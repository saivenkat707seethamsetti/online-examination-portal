const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 3000;
const JWT_SECRET = 'super_secret_exam_key_2026';

app.use(express.json());
app.use(express.static('public'));
app.use('/uploads', express.static('uploads'));

// --- MULTER SETUP FOR ID CARD UPLOADS ---
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, 'uploads/'),
    filename: (req, file, cb) => cb(null, `${Date.now()}-${file.originalname}`)
});
const upload = multer({ storage });

// --- DATABASE SETUP (SQLite) ---
const db = new sqlite3.Database('./exam_portal.db');

db.serialize(() => {
    // Users Table
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_code TEXT UNIQUE,
        name TEXT,
        email TEXT UNIQUE,
        password TEXT,
        role TEXT DEFAULT 'student',
        camera_verified INTEGER DEFAULT 0,
        id_card_path TEXT,
        exam_token TEXT UNIQUE,
        link_open_count INTEGER DEFAULT 0,
        exam_submitted INTEGER DEFAULT 0
    )`);

    // Submissions Table
    db.run(`CREATE TABLE IF NOT EXISTS submissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        aptitude_score INTEGER,
        reasoning_score INTEGER,
        logical_score INTEGER,
        total_score INTEGER,
        submitted_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )`);

    // Create Default Admin Account (admin@portal.com / admin123)
    const adminHash = bcrypt.hashSync('admin123', 10);
    db.run(`INSERT OR IGNORE INTO users (student_code, name, email, password, role) 
            VALUES ('ADMIN01', 'System Administrator', 'admin@portal.com', ?, 'admin')`, [adminHash]);
});

// --- SAMPLE EXAM QUESTIONS (Served securely from backend) ---
const EXAM_QUESTIONS = {
    aptitude: [
        { id: 'a1', q: 'If a train travels 60 km in 45 minutes, what is its speed in km/h?', options: ['75 km/h', '80 km/h', '85 km/h', '90 km/h'], ans: 1 },
        { id: 'a2', q: 'What is 15% of 240?', options: ['30', '36', '42', '48'], ans: 1 }
    ],
    reasoning: [
        { id: 'r1', q: 'Find the next number in the series: 2, 6, 12, 20, 30, ?', options: ['40', '42', '44', '46'], ans: 1 },
        { id: 'r2', q: 'If CAT is coded as 3120, how is DOG coded?', options: ['4157', '4158', '3157', '4147'], ans: 0 }
    ],
    logical: [
        { id: 'l1', q: 'All roses are flowers. Some flowers fade quickly. Therefore:', options: ['All roses fade quickly', 'Some roses may fade quickly', 'No roses fade quickly', 'None of the above'], ans: 1 },
        { id: 'l2', q: 'Which word does NOT belong with the others?', options: ['Index', 'Glossary', 'Chapter', 'Book'], ans: 3 }
    ]
};

// --- MIDDLEWARE FOR AUTH & ROLE PROTECTION ---
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access denied. Please log in.' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid or expired session.' });
        req.user = user;
        next();
    });
}

function requireAdmin(req, res, next) {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin privileges required.' });
    next();
}

// --- AUTH ROUTES ---
app.post('/api/register', (req, res) => {
    const { name, email, password, student_code } = req.body;
    if (!name || !email || !password || !student_code) {
        return res.status(400).json({ error: 'All fields are required.' });
    }
    const hash = bcrypt.hashSync(password, 10);
    db.run(`INSERT INTO users (student_code, name, email, password, role) VALUES (?, ?, ?, ?, 'student')`,
        [student_code, name, email, hash],
        function (err) {
            if (err) return res.status(400).json({ error: 'Email or Student ID already exists.' });
            res.json({ message: 'Registration successful! Please log in.' });
        }
    );
});

app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    db.get(`SELECT * FROM users WHERE email = ?`, [email], (err, user) => {
        if (err || !user || !bcrypt.compareSync(password, user.password)) {
            return res.status(401).json({ error: 'Invalid email or password.' });
        }
        const token = jwt.sign({ id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '4h' });
        res.json({ token, role: user.role, name: user.name });
    });
});

// --- STUDENT DASHBOARD ROUTES ---
app.get('/api/student/profile', authenticateToken, (req, res) => {
    db.get(`SELECT id, student_code, name, email, camera_verified, id_card_path, exam_token, link_open_count, exam_submitted 
            FROM users WHERE id = ?`, [req.user.id], (err, row) => {
        if (err || !row) return res.status(404).json({ error: 'Student not found.' });
        res.json(row);
    });
});

app.post('/api/student/verify', authenticateToken, upload.single('idCard'), (req, res) => {
    const { cameraVerified } = req.body;
    if (cameraVerified !== 'true' || !req.file) {
        return res.status(400).json({ error: 'Both camera check and ID card upload are required.' });
    }

    const idCardPath = `/uploads/${req.file.filename}`;
    // Automatically generate unique link upon successful verification (can also be triggered by admin)
    const uniqueToken = uuidv4();

    db.run(`UPDATE users SET camera_verified = 1, id_card_path = ?, exam_token = COALESCE(exam_token, ?) WHERE id = ?`,
        [idCardPath, uniqueToken, req.user.id],
        function (err) {
            if (err) return res.status(500).json({ error: 'Verification update failed.' });
            res.json({ message: 'Verification completed and unique exam link generated!' });
        }
    );
});

// --- SECURE EXAM ACCESS & LINK COUNT VALIDATION ---
app.post('/api/exam/access/:token', authenticateToken, (req, res) => {
    const { token } = req.params;

    db.get(`SELECT * FROM users WHERE exam_token = ?`, [token], (err, student) => {
        if (err || !student) {
            return res.status(404).json({ error: 'Invalid examination link.' });
        }

        // Security Check 1: Link belongs strictly to the logged-in student
        if (student.id !== req.user.id) {
            return res.status(403).json({ error: 'Unauthorized: This examination link belongs to another student.' });
        }

        // Security Check 2: Verification complete
        if (!student.camera_verified || !student.id_card_path) {
            return res.status(403).json({ error: 'Identity verification incomplete.' });
        }

        // Security Check 3: Already submitted
        if (student.exam_submitted) {
            return res.status(403).json({ error: 'You have already submitted this examination.' });
        }

        // Security Check 4: Maximum 2 Openings Allowed
        if (student.link_open_count >= 2) {
            return res.status(403).json({ 
                blocked: true,
                error: 'LINK EXPIRED: Maximum limit of 2 openings reached. Access is permanently blocked.' 
            });
        }

        // Increment open count in database
        const newCount = student.link_open_count + 1;
        db.run(`UPDATE users SET link_open_count = ? WHERE id = ?`, [newCount, student.id], (updateErr) => {
            if (updateErr) return res.status(500).json({ error: 'Database error.' });

            // Strip correct answers before sending questions to frontend
            const sanitizedQuestions = {};
            for (const section in EXAM_QUESTIONS) {
                sanitizedQuestions[section] = EXAM_QUESTIONS[section].map(({ id, q, options }) => ({ id, q, options }));
            }

            res.json({
                message: `Access granted (Attempt ${newCount} of 2)`,
                attempt: newCount,
                questions: sanitizedQuestions
            });
        });
    });
});

// --- EXAM SUBMISSION ---
app.post('/api/exam/submit', authenticateToken, (req, res) => {
    const { answers } = req.body; // Format: { a1: 1, a2: 0, ... }

    db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, student) => {
        if (err || !student) return res.status(404).json({ error: 'Student not found.' });
        if (student.exam_submitted) return res.status(400).json({ error: 'Exam already submitted.' });

        let aptScore = 0, reaScore = 0, logScore = 0;

        EXAM_QUESTIONS.aptitude.forEach(q => { if (answers[q.id] === q.ans) aptScore++; });
        EXAM_QUESTIONS.reasoning.forEach(q => { if (answers[q.id] === q.ans) reaScore++; });
        EXAM_QUESTIONS.logical.forEach(q => { if (answers[q.id] === q.ans) logScore++; });

        const totalScore = aptScore + reaScore + logScore;

        db.run(`INSERT INTO submissions (user_id, aptitude_score, reasoning_score, logical_score, total_score) 
                VALUES (?, ?, ?, ?, ?)`,
            [student.id, aptScore, reaScore, logScore, totalScore],
            function (subErr) {
                if (subErr) return res.status(500).json({ error: 'Failed to save submission.' });

                db.run(`UPDATE users SET exam_submitted = 1 WHERE id = ?`, [student.id], () => {
                    res.json({ message: 'Your examination has been submitted successfully!' });
                });
            }
        );
    });
});

// --- ADMIN DASHBOARD ROUTES ---
app.get('/api/admin/students', authenticateToken, requireAdmin, (req, res) => {
    const query = `
        SELECT u.id, u.student_code, u.name, u.email, u.camera_verified, u.id_card_path, 
               u.exam_token, u.link_open_count, u.exam_submitted,
               s.aptitude_score, s.reasoning_score, s.logical_score, s.total_score, s.submitted_at
        FROM users u
        LEFT JOIN submissions s ON u.id = s.user_id
        WHERE u.role = 'student'
    `;
    db.all(query, [], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Failed to fetch students.' });
        res.json(rows);
    });
});

app.post('/api/admin/generate-link/:studentId', authenticateToken, requireAdmin, (req, res) => {
    const { studentId } = req.params;
    const newToken = uuidv4();
    db.run(`UPDATE users SET exam_token = ?, link_open_count = 0 WHERE id = ? AND camera_verified = 1`,
        [newToken, studentId],
        function (err) {
            if (err || this.changes === 0) {
                return res.status(400).json({ error: 'Student must complete verification before link generation.' });
            }
            res.json({ message: 'Unique exam link generated!', token: newToken });
        }
    );
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));