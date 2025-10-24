// Load environment variables (for email)
require('dotenv').config();

// Import necessary libraries
const express = require('express');
const nunjucks = require('nunjucks');
const session = require('express-session');
const flash = require('connect-flash');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const multer = require('multer');
const nodemailer = require('nodemailer');
// const jwt = require('jsonwebtoken'); // No longer needed for password reset link
const crypto = require('crypto');
const fs = require('fs');
const { promisify } = require('util');

// --- App Configuration ---
const app = express();
const port = 5001;
const SECRET_KEY = 'taskpilot_secret_key_change_me';
const DB_FILE = 'taskpilot.db';

// Database Connection (SQLite)
const db = new sqlite3.Database(DB_FILE, (err) => {
    if (err) console.error(err.message);
    else console.log('Connected to the SQLite database.');
});

db.run = promisify(db.run);
db.get = promisify(db.get);
db.all = promisify(db.all);

const createTables = async () => {
    await db.run('PRAGMA foreign_keys = ON;');
    // UPDATED: Added reset_otp and reset_otp_expires_at columns to users table
    await db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT, is_verified BOOLEAN DEFAULT 0, verification_code TEXT, reset_otp TEXT, reset_otp_expires_at DATETIME, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
    await db.run(`CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, owner_id INTEGER, name TEXT, description TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE)`);
    await db.run(`CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT, title TEXT, description TEXT, status TEXT DEFAULT 'To-Do', deadline TEXT, priority TEXT DEFAULT 'Medium', created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE)`);
    await db.run(`CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT, filename TEXT, filepath TEXT, uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE)`);
    await db.run(`CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT, author_type TEXT, content TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE)`);
    console.log('Database tables are ready.');
};
createTables();

const nunjucksEnv = nunjucks.configure('templates', { autoescape: true, express: app });
nunjucksEnv.addFilter('date', (date) => { if (!date) return 'Not Assigned'; try { const d = new Date(date); d.setMinutes(d.getMinutes() + d.getTimezoneOffset()); return d.toISOString().split('T')[0]; } catch (e) { return 'Invalid Date'; } });

app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: SECRET_KEY, resave: false, saveUninitialized: false, cookie: { maxAge: 1000 * 60 * 60 * 24 } })); // 24 hour session
app.use(flash());
app.use((req, res, next) => { res.locals.messages = req.flash(); res.locals.session = req.session; next(); });
const uploadDir = 'uploads';
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
const storage = multer.diskStorage({ destination: (req, file, cb) => cb(null, 'uploads/'), filename: (req, file, cb) => cb(null, `${crypto.randomBytes(8).toString('hex')}_${file.originalname}`) });
const upload = multer({ storage: storage });
const isLoggedIn = (req, res, next) => { if (!req.session.userId) { req.flash('danger', 'You must be logged in.'); return res.redirect('/login'); } next(); };
const processTasks = (tasks) => {
    const today = new Date(); today.setHours(0, 0, 0, 0);
    return tasks.map(task => {
        let is_overdue = false; if (task.deadline && task.status !== 'Done') { const deadlineDate = new Date(task.deadline); if (deadlineDate < today) is_overdue = true; }
        return { ...task, is_overdue };
    });
};

// --- ROUTES ---
app.get('/', (req, res) => res.render('index.html'));
app.get('/register', (req, res) => res.render('register.html'));
app.post('/register', async (req, res) => {
    const { username, email, password, confirm_password } = req.body;
    if (password !== confirm_password) {
        req.flash('danger', 'Passwords do not match.');
        return res.redirect('/register');
    }
    try {
        const existingUser = await db.get('SELECT id FROM users WHERE username = ? OR email = ?', [username, email]);
        if (existingUser) {
            req.flash('danger', 'Username or email already exists.');
            return res.redirect('/register');
        }
        const passwordHash = await bcrypt.hash(password, 10);
        const verificationCode = crypto.randomInt(100000, 999999).toString();
        await db.run('INSERT INTO users (username, email, password_hash, verification_code) VALUES (?, ?, ?, ?)', [username, email, passwordHash, verificationCode]);
        try {
            const transporter = nodemailer.createTransport({ service: 'gmail', auth: { user: process.env.MAIL_USERNAME, pass: process.env.MAIL_PASSWORD }, connectionTimeout: 15000 });
            await transporter.sendMail({ from: `"TaskPilot" <${process.env.MAIL_USERNAME}>`, to: email, subject: 'Verify Your TaskPilot Account', text: `Your verification code is: ${verificationCode}` });
            req.session.verify_email = email;
            req.flash('success', 'Registration successful! Check email for verification code.');
            res.redirect('/verify_email');
        } catch (mailError) {
            console.error("Mail Error:", mailError);
            req.flash('danger', 'Could not send verification email. Account created, but verification needed later.');
            req.session.verify_email = email;
             res.redirect('/verify_email');
        }
    } catch (err) {
        console.error("Registration Error:", err);
        req.flash('danger', 'Server error during registration.');
        res.redirect('/register');
    }
});
app.get('/verify_email', (req, res) => { if (!req.session.verify_email) return res.redirect('/register'); res.render('verify_email.html'); });
app.post('/verify_email', async (req, res) => {
    const { code } = req.body; const email = req.session.verify_email; if (!email) return res.redirect('/register');
    const user = await db.get('SELECT * FROM users WHERE email = ?', [email]);
    if (user && user.verification_code === code) {
        await db.run('UPDATE users SET is_verified = 1, verification_code = NULL WHERE email = ?', [email]);
        delete req.session.verify_email;
        req.flash('success', 'Email verified! Please log in.');
        res.redirect('/login');
    } else {
        req.flash('danger', 'Invalid verification code.');
        res.redirect('/verify_email');
    }
});
app.get('/login', (req, res) => res.render('login.html'));
app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = await db.get('SELECT * FROM users WHERE username = ?', [username]);
    if (user && await bcrypt.compare(password, user.password_hash)) {
        if (!user.is_verified) {
            req.session.verify_email = user.email;
            req.flash('danger', 'Account not verified. Check email.');
            return res.redirect('/verify_email');
        }
        req.session.userId = user.id; req.session.username = user.username;
        res.redirect('/dashboard');
    } else {
        req.flash('danger', 'Invalid credentials');
        res.redirect('/login');
    }
});
app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/')));

// --- UPDATED: Password Reset Flow (OTP Based) ---

app.get('/forgot_password', (req, res) => res.render('forgot_password.html'));

app.post('/forgot_password', async (req, res) => {
    const { email } = req.body;
    const user = await db.get('SELECT id, email FROM users WHERE email = ?', [email]);

    if (user) {
        try {
            const otp = crypto.randomInt(100000, 999999).toString();
            const expiresAt = new Date(Date.now() + 5 * 60 * 1000); // 5 minutes from now

            // Store OTP and expiry in database
            await db.run('UPDATE users SET reset_otp = ?, reset_otp_expires_at = ? WHERE email = ?', [otp, expiresAt.toISOString(), email]);

            const transporter = nodemailer.createTransport({ service: 'gmail', auth: { user: process.env.MAIL_USERNAME, pass: process.env.MAIL_PASSWORD }, connectionTimeout: 15000 });
            await transporter.sendMail({ from: `"TaskPilot" <${process.env.MAIL_USERNAME}>`, to: user.email, subject: 'Your TaskPilot Password Reset Code', text: `Your password reset code is: ${otp}\nThis code will expire in 5 minutes.` });

            req.session.reset_email = email; // Store email in session to know who is verifying
            req.flash('success', 'A 6-digit OTP has been sent to your email.');
            res.redirect('/verify_otp'); // Redirect to OTP entry page

        } catch (mailError) {
            console.error("Mail Error:", mailError);
            req.flash('danger', 'Could not send OTP email.');
            res.redirect('/forgot_password');
        }
    } else {
        // Still show a generic success message for security
        req.flash('success', 'If an account with that email exists, an OTP has been sent.');
        res.redirect('/forgot_password'); // Redirect back to allow another try without revealing existence
    }
});

// NEW: Routes for OTP Verification
app.get('/verify_otp', (req, res) => {
    if (!req.session.reset_email) {
        // If user lands here without requesting OTP, redirect them
        return res.redirect('/forgot_password');
    }
    res.render('verify_otp.html');
});

app.post('/verify_otp', async (req, res) => {
    const { code } = req.body;
    const email = req.session.reset_email;

    if (!email) {
        return res.redirect('/forgot_password');
    }

    const user = await db.get('SELECT reset_otp, reset_otp_expires_at FROM users WHERE email = ?', [email]);

    if (user && user.reset_otp === code) {
        const now = new Date();
        const expiresAt = new Date(user.reset_otp_expires_at);

        if (now > expiresAt) {
            // Clear expired OTP
            await db.run('UPDATE users SET reset_otp = NULL, reset_otp_expires_at = NULL WHERE email = ?', [email]);
            req.flash('danger', 'OTP has expired. Please request a new one.');
            return res.redirect('/forgot_password');
        }

        // OTP is correct and not expired
        req.session.otp_verified_email = email; // Mark email as verified for reset
        delete req.session.reset_email; // Clean up temporary session data
        await db.run('UPDATE users SET reset_otp = NULL, reset_otp_expires_at = NULL WHERE email = ?', [email]); // Clear OTP from DB

        res.redirect('/reset_password'); // Redirect to the final password setting page

    } else {
        req.flash('danger', 'Invalid OTP. Please try again.');
        res.redirect('/verify_otp');
    }
});

// UPDATED: Reset Password Routes (Now rely on session after OTP)
app.get('/reset_password', (req, res) => {
    // Check if OTP was successfully verified in the session
    if (!req.session.otp_verified_email) {
        req.flash('danger', 'Please verify the OTP first.');
        return res.redirect('/forgot_password');
    }
    res.render('reset_password.html'); // No need to pass token anymore
});

app.post('/reset_password', async (req, res) => {
    const email = req.session.otp_verified_email;
    const { password } = req.body;

    // Check if OTP was successfully verified
    if (!email) {
        req.flash('danger', 'Session expired or invalid. Please start again.');
        return res.redirect('/forgot_password');
    }

    try {
        const passwordHash = await bcrypt.hash(password, 10);
        await db.run('UPDATE users SET password_hash = ? WHERE email = ?', [passwordHash, email]);
        delete req.session.otp_verified_email; // Clean up session
        req.flash('success', 'Password updated successfully! Please log in.');
        res.redirect('/login');
    } catch (err) {
        console.error("Password Update Error:", err);
        req.flash('danger', 'Failed to update password.');
        res.redirect('/reset_password');
    }
});


// --- Other Routes (Dashboard, Project, Tasks, Files, Notes, Client) ---
// These remain unchanged from the last complete version...
app.get('/dashboard', isLoggedIn, async (req, res) => {
    const projects = await db.all('SELECT * FROM projects WHERE owner_id = ? ORDER BY created_at DESC', [req.session.userId]);
    const tasks = await db.all('SELECT t.status FROM tasks t JOIN projects p ON t.project_id = p.id WHERE p.owner_id = ?', [req.session.userId]);
    let doneCount = 0, pendingCount = 0;
    tasks.forEach(task => task.status === 'Done' ? doneCount++ : pendingCount++);
    res.render('dashboard.html', { projects, doneCount, pendingCount });
});
app.post('/create_project', isLoggedIn, async (req, res) => {
    const { name, description, requested_id } = req.body;
    let projectId = crypto.randomBytes(4).toString('hex');
    let id_message = '';
    if (requested_id && /^[a-zA-Z0-9]{8}$/.test(requested_id)) {
        try {
            const existingProject = await db.get('SELECT id FROM projects WHERE id = ?', [requested_id]);
            if (!existingProject) { projectId = requested_id; id_message = `Project created with your requested ID: ${projectId}`; }
            else { id_message = `Requested Project ID "${requested_id}" is taken. Random ID generated: ${projectId}`; req.flash('warning', id_message); }
        } catch (err) { console.error(err); id_message = `Error checking ID. Random ID generated: ${projectId}`; req.flash('warning', id_message); }
    } else if (requested_id) { id_message = `Requested ID invalid. Random ID generated: ${projectId}`; req.flash('warning', 'Requested Project ID was invalid (must be 8 alphanumeric characters). A random ID was generated.'); }
    else { id_message = `Project created with random ID: ${projectId}`; }
    try {
        await db.run('INSERT INTO projects (id, owner_id, name, description) VALUES (?, ?, ?, ?)', [projectId, req.session.userId, name, description]);
        req.flash('success', id_message);
    } catch (err) { console.error(err); req.flash('danger', 'Could not create project.'); }
    res.redirect('/dashboard');
});
app.post('/delete_project/:id', isLoggedIn, async (req, res) => { await db.run('DELETE FROM projects WHERE id = ? AND owner_id = ?', [req.params.id, req.session.userId]); req.flash('success', 'Project deleted.'); res.redirect('/dashboard'); });
app.get('/project/:id', isLoggedIn, async (req, res) => {
    const { id } = req.params; const { status, priority } = req.query;
    const project = await db.get('SELECT * FROM projects WHERE id = ? AND owner_id = ?', [id, req.session.userId]);
    if (!project) return res.redirect('/dashboard');
    let tasksQuery = 'SELECT * FROM tasks WHERE project_id = ?'; const queryParams = [id];
    if (status && status !== 'All') { queryParams.push(status); tasksQuery += ' AND status = ?'; }
    if (priority && priority !== 'All') { queryParams.push(priority); tasksQuery += ' AND priority = ?'; }
    tasksQuery += ' ORDER BY created_at DESC';
    const [tasks, files, notes] = await Promise.all([ db.all(tasksQuery, queryParams), db.all('SELECT * FROM files WHERE project_id = ? ORDER BY uploaded_at DESC', [id]), db.all('SELECT * FROM notes WHERE project_id = ? ORDER BY created_at DESC', [id]) ]);
    res.render('project.html', { project, tasks: processTasks(tasks), files, notes, filters: { status, priority } });
});
app.post('/add_task', isLoggedIn, async (req, res) => {
    const { project_id, title, description, deadline, status, priority } = req.body;
    await db.run('INSERT INTO tasks (project_id, title, description, status, deadline, priority) VALUES (?, ?, ?, ?, ?, ?)', [project_id, title, description, status, deadline || null, priority]);
    res.redirect(`/project/${project_id}`);
});
app.post('/update_task/:id', isLoggedIn, async (req, res) => {
    const { id } = req.params; const { title, description, deadline, status, priority } = req.body;
    const task = await db.get('SELECT project_id FROM tasks WHERE id = ?', [id]);
    if (task) { await db.run('UPDATE tasks SET title = ?, description = ?, deadline = ?, status = ?, priority = ? WHERE id = ?', [title, description, deadline || null, status, priority, id]); res.redirect(`/project/${task.project_id}`); }
    else res.redirect('/dashboard');
});
app.post('/delete_task/:id', isLoggedIn, async (req, res) => {
    const task = await db.get('SELECT project_id FROM tasks WHERE id = ?', [req.params.id]);
    if (task) { await db.run('DELETE FROM tasks WHERE id = ?', [req.params.id]); res.redirect(`/project/${task.project_id}`); }
    else res.redirect('/dashboard');
});
app.post('/upload_file/:id', isLoggedIn, upload.array('files', 10), async (req, res) => {
    const { id } = req.params; if (!req.files || req.files.length === 0) { req.flash('danger', 'No files were selected.'); return res.redirect(`/project/${id}`); }
    try { await Promise.all(req.files.map(file => { const { originalname, path: filepath } = file; const normalizedFilepath = filepath.replace(/\\/g, "/"); return db.run('INSERT INTO files (project_id, filename, filepath) VALUES (?, ?, ?)', [id, originalname, normalizedFilepath]); })); req.flash('success', `${req.files.length} file(s) uploaded.`); }
    catch (err) { console.error("File Upload DB Error:", err); req.flash('danger', 'Error saving file records.'); req.files.forEach(file => fs.unlink(file.path, unlinkErr => { if(unlinkErr) console.error("Error deleting uploaded file:", unlinkErr); })); }
    res.redirect(`/project/${id}`);
});
app.get('/download/:id', async (req, res) => { const file = await db.get('SELECT * FROM files WHERE id = ?', [req.params.id]); if (file) res.download(file.filepath, file.filename); else res.status(404).send('File not found.'); });
app.post('/add_note/:id', isLoggedIn, async (req, res) => { await db.run('INSERT INTO notes (project_id, author_type, content) VALUES (?, ?, ?)', [req.params.id, 'freelancer', req.body.content]); res.redirect(`/project/${req.params.id}`); });
app.post('/add_suggestion/:id', async (req, res) => { await db.run('INSERT INTO notes (project_id, author_type, content) VALUES (?, ?, ?)', [req.params.id, 'client', req.body.content]); res.redirect(`/client/${req.params.id}`); });
app.get('/client', (req, res) => res.render('client_lookup.html'));
app.post('/client', (req, res) => res.redirect(`/client/${req.body.project_id}`));
app.get('/client/:id', async (req, res) => {
    const { id } = req.params; const project = await db.get('SELECT * FROM projects WHERE id = ?', [id]);
    if (!project) return res.redirect('/client');
    const [tasks, files, notes] = await Promise.all([ db.all('SELECT * FROM tasks WHERE project_id = ? ORDER BY created_at DESC', [id]), db.all('SELECT * FROM files WHERE project_id = ? ORDER BY uploaded_at DESC', [id]), db.all('SELECT * FROM notes WHERE project_id = ? ORDER BY created_at DESC', [id]) ]);
    const progress = tasks.length > 0 ? Math.round(tasks.filter(t => t.status === 'Done').length / tasks.length * 100) : 0;
    res.render('client_view.html', { project, tasks: processTasks(tasks), files, notes, progress });
});

app.listen(port, () => console.log(`Server running at http://127.0.0.1:${port}`));