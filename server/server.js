require('dotenv').config();

// ================= CRITICAL SECURITY ENV CHECK =================
if (!process.env.DATABASE_URL || !process.env.JWT_SECRET) {
    console.error("❌ Fatal Error: Critical Security Environment Variables Missing!");
    process.exit(1);
}

const express = require('express');
const compression = require('compression');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const path = require('path');

const pool = require('./db');

// ১. ডাটাবেজে দরকারি কলাম অটো তৈরি করা (এরর এড়ানোর জন্য)
async function ensureAuthColumns() {
    try {
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS logo_url TEXT;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS fssai_no TEXT;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS trade_license TEXT;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS gstin TEXT;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS gst_rate NUMERIC(5,2) DEFAULT 5.0;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS charge_gst BOOLEAN DEFAULT FALSE;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS service_charge_enabled BOOLEAN DEFAULT FALSE;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS service_charge_percent NUMERIC(5,2) DEFAULT 5.0;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS packaging_enabled BOOLEAN DEFAULT TRUE;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS packaging_fee NUMERIC(10,2) DEFAULT 15.0;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS address TEXT;`);
        await pool.query(`ALTER TABLE restaurants ADD COLUMN IF NOT EXISTS upi_id TEXT;`);
        await pool.query(`ALTER TABLE restaurant_users ADD COLUMN IF NOT EXISTS quick_pin_hash TEXT;`);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS staff_device_sessions (
                id SERIAL PRIMARY KEY,
                restaurant_id TEXT NOT NULL,
                role TEXT NOT NULL,
                device_id TEXT NOT NULL,
                session_token TEXT NOT NULL UNIQUE,
                device_name TEXT,
                staff_name TEXT,
                ip_address TEXT,
                logged_in_at TIMESTAMPTZ DEFAULT NOW(),
                last_active_at TIMESTAMPTZ DEFAULT NOW(),
                UNIQUE (restaurant_id, role, device_id)
            );
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS menu_categories (
                id SERIAL PRIMARY KEY,
                restaurant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT NOW(),
                UNIQUE (restaurant_id, name)
            );
        `);
        await pool.query(`
            CREATE TABLE IF NOT EXISTS menu_combos (
                id SERIAL PRIMARY KEY,
                restaurant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT,
                price NUMERIC(10,2) NOT NULL DEFAULT 0,
                original_price NUMERIC(10,2),
                image_url TEXT,
                items JSONB DEFAULT '[]'::jsonb,
                available BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
        `);
        await pool.query(`
            ALTER TABLE sales_invoices
            ADD COLUMN IF NOT EXISTS items JSONB DEFAULT '[]'::jsonb;
        `);
        await pool.query(`
            ALTER TABLE orders
            ADD COLUMN IF NOT EXISTS is_pantry BOOLEAN DEFAULT FALSE,
            ADD COLUMN IF NOT EXISTS is_parcel BOOLEAN DEFAULT FALSE,
            ADD COLUMN IF NOT EXISTS notes TEXT DEFAULT '',
            ADD COLUMN IF NOT EXISTS payment_mode VARCHAR(50) DEFAULT 'Cash',
            ADD COLUMN IF NOT EXISTS order_type VARCHAR(50) DEFAULT 'Dine-In',
            ADD COLUMN IF NOT EXISTS station VARCHAR(50) DEFAULT 'Kitchen';
        `);
        console.log("✅ Auth & Restaurant Settings columns verified.");
    } catch (e) {
        console.error("⚠️ Schema check warning:", e.message);
    }
}
ensureAuthColumns();

// Email OTP pathanor helper (Gmail SMTP - 100% free)
async function sendOtpEmail(toEmail, otpCode) {
    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        console.log(`⚠️ EMAIL_USER / EMAIL_PASS set kora nei. [Email OTP] ${toEmail} -> ${otpCode}`);
        return false;
    }
    try {
        const nodemailer = require('nodemailer');
        const transporter = nodemailer.createTransport({
            service: 'gmail',
            auth: {
                user: process.env.EMAIL_USER,
                pass: process.env.EMAIL_PASS
            }
        });

        await transporter.sendMail({
            from: `"OrderTrack Security" <${process.env.EMAIL_USER}>`,
            to: toEmail,
            subject: `${otpCode} is your OrderTrack verification OTP`,
            html: `
                <div style="font-family:Arial,sans-serif;max-width:420px;margin:0 auto;padding:20px;border:1px solid #eee;border-radius:12px;">
                    <h2 style="color:#9e1c34;margin:0 0 10px;">OrderTrack Verification</h2>
                    <p style="font-size:14px;color:#333;">Apnar email verify korar 6-digit OTP holo:</p>
                    <div style="font-size:28px;font-weight:bold;letter-spacing:6px;color:#111;background:#f4f4f5;padding:12px;text-align:center;border-radius:8px;margin:14px 0;">
                        ${otpCode}
                    </div>
                    <p style="font-size:12px;color:#666;">Ei OTP 10 minute valid thakbe. Karo sathe share korben na.</p>
                </div>
            `
        });
        console.log(`📧 Email OTP sent to ${toEmail}`);
        return true;
    } catch (err) {
        console.error('❌ Email OTP Error:', err.message);
        return false;
    }
}

// ২. ফোন নম্বর (+91 সরিয়ে ১০ সংখ্যা) ও ইমেইল (ছোট হাতের) নরমালাইজ করা
function normalizeIdentifier(raw) {
    const val = String(raw || '').trim();
    if (!val) return '';
    if (val.includes('@')) return val.toLowerCase();
    const digits = val.replace(/\D/g, '');
    if (digits.length >= 10) return digits.slice(-10);
    return val.toLowerCase();
}

// ৩. Strong Password চেক (কমপক্ষে ৮ অক্ষর: ১টি বড় হাতের, ১টি ছোট হাতের, ১টি সংখ্যা, ১টি স্পেশাল ক্যারেক্টার)
const STRONG_PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#^()_+\-=\[\]{};':"\\|,.<>\/?]).{8,}$/;
function isStrongPassword(pass) {
    return STRONG_PASSWORD_REGEX.test(String(pass || ''));
}

const app = express();
app.set('trust proxy', 1);
app.use(compression());

// স্ট্যাটিক ফাইল ও রুট রাউট
app.use(express.static(path.join(__dirname, '../')));
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '../src/admin/index.html'));
});

const server = http.createServer(app);
const io = new Server(server, {
    cors: { origin: ["http://localhost:3000", "http://localhost:5500", "http://127.0.0.1:5500", "https://order-track-qibw.onrender.com"] }
});

// ================= ADVANCED FIREWALL & HARDENING =================
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
    origin: ['http://localhost:3000', 'http://localhost:5500', 'http://127.0.0.1:5500', 'https://order-track-qibw.onrender.com'],
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    credentials: true
}));

app.use(express.json({ limit: '10kb' }));

const globalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 2000,
    message: { error: "Firewall Block: Too many requests from this IP. Try again later." }
});
app.use('/api/', globalLimiter);

const authLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 50,
    message: { error: "Security Alert: Too many login or OTP attempts. Please wait 10 minutes." }
});
app.use('/api/auth/', authLimiter);

// ================= AUTHENTICATION MIDDLEWARE =================
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: "Access token missing!" });
    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: "Invalid or expired token!" });
        req.user = user;
        next();
    });
};

// ================= PLAN LIMITS HELPER =================
function getPlanLimits(planName) {
    const plan = (planName || '').toLowerCase();
    if (plan.includes('basic') || plan.includes('starter') || plan.includes('trial') || plan.includes('free')) {
        return { maxTables: 15, maxWaiters: 0, dataMonths: 1, excelAllowed: false };
    } else if (plan.includes('pro') || plan.includes('professional')) {
        return { maxTables: -1, maxWaiters: 2, dataMonths: 6, excelAllowed: true };
    } else { // Premium / Enterprise
        return { maxTables: -1, maxWaiters: -1, dataMonths: -1, excelAllowed: true };
    }
}

// ================= SUBSCRIPTION VERIFICATION MIDDLEWARE =================
const verifySubscription = async (req, res, next) => {
    try {
        // ১. যদি JWT Token থাকে, সেখান থেকেও restaurantId বের করার চেষ্টা করা
        let tokenRestoId = null;
        const authHeader = req.headers?.['authorization'];
        if (authHeader && authHeader.startsWith('Bearer ')) {
            try {
                const decoded = jwt.verify(authHeader.split(' ')[1], process.env.JWT_SECRET);
                tokenRestoId = decoded.restaurantId || decoded.restaurant_id || decoded.id;
            } catch (e) {}
        }

        // ২. সম্ভাব্য সব জায়গা থেকে restaurant_id খোঁজা
        const rawId = req.body?.restaurantId || req.body?.restaurant_id || 
                      req.headers?.['x-restaurant-id'] || 
                      req.query?.restaurant_id || req.query?.restaurantId || 
                      req.params?.restaurantId || req.params?.restaurant_id ||
                      tokenRestoId;

        let restaurant;
        let restaurant_id = rawId ? decodeURIComponent(rawId).trim() : null;

        if (restaurant_id) {
            const result = await pool.query(
                "SELECT id, subscription_status, plan_expires_at, assigned_plan FROM restaurants WHERE id = $1",
                [restaurant_id]
            );
            restaurant = result.rows[0];
        }

        // ৩. যদি ফ্রন্টএন্ড থেকে কোনো ID না পাঠায় (যাতে 400 এরর না আসে), ডাটাবেসের প্রথম রেস্টুরেন্টটি নেওয়া হবে
        if (!restaurant) {
            const fallbackRes = await pool.query(
                "SELECT id, subscription_status, plan_expires_at, assigned_plan FROM restaurants ORDER BY created_at DESC LIMIT 1"
            );
            if (fallbackRes.rows.length === 0) {
                return res.status(404).json({ error: "No restaurant found in database." });
            }
            restaurant = fallbackRes.rows[0];
            restaurant_id = restaurant.id;
        }

        const now = new Date();
        const expiresAt = restaurant.plan_expires_at ? new Date(restaurant.plan_expires_at) : new Date(now.getTime() + 86400000);

        if (restaurant.subscription_status !== 'ACTIVE' || expiresAt < now) {
            return res.status(403).json({ 
                error: "Your subscription has expired or is inactive. Please renew your plan." 
            });
        }

        req.restaurantId = restaurant_id;
        req.assignedPlan = restaurant.assigned_plan || 'Basic';
        req.planLimits = getPlanLimits(req.assignedPlan);
        next();
    } catch (err) {
        console.error("Subscription Verification Error:", err.message);
        res.status(500).json({ error: "Internal server error during subscription check." });
    }
};

// ================= ENTERPRISE DB TABLES & PERFORMANCE INDEXING =================
async function initOrderTrackEnterpriseDB() {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS subscription_plans (
                plan_name VARCHAR(100) PRIMARY KEY,
                price NUMERIC(10,2) DEFAULT 0,
                duration_days INT DEFAULT 365,
                max_staff INT DEFAULT 5,
                description TEXT
            );

            CREATE TABLE IF NOT EXISTS restaurants (
                id VARCHAR(64) PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                phone VARCHAR(20) UNIQUE NOT NULL,
                email VARCHAR(255) UNIQUE NOT NULL,
                image_url TEXT,
                subscription_status VARCHAR(50) DEFAULT 'ACTIVE',
                assigned_plan VARCHAR(50) DEFAULT 'Professional',
                plan_expires_at TIMESTAMP DEFAULT (NOW() + INTERVAL '365 days'),
                upi_id VARCHAR(100) DEFAULT 'restaurant@okaxis',
                charge_gst BOOLEAN DEFAULT FALSE,
                gstin VARCHAR(50),
                fssai_lic_no VARCHAR(50),
                trade_reg_no VARCHAR(50),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS restaurant_users (
                id SERIAL PRIMARY KEY,
                restaurant_id VARCHAR(64) REFERENCES restaurants(id) ON DELETE CASCADE,
                email VARCHAR(255) UNIQUE NOT NULL,
                phone VARCHAR(20) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role VARCHAR(50) DEFAULT 'Manager',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS phone_otps (
                identifier VARCHAR(255) PRIMARY KEY,
                otp_code VARCHAR(6) NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                verified BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS authorized_devices (
                id SERIAL PRIMARY KEY,
                restaurant_id VARCHAR(64) REFERENCES restaurants(id) ON DELETE CASCADE,
                device_uuid VARCHAR(255) UNIQUE NOT NULL,
                device_name VARCHAR(100),
                quick_pin_hash VARCHAR(255),
                role VARCHAR(50) DEFAULT 'Staff',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS menu_items (
                id SERIAL PRIMARY KEY,
                restaurant_id VARCHAR(64) REFERENCES restaurants(id) ON DELETE CASCADE,
                name VARCHAR(255) NOT NULL,
                category VARCHAR(100) NOT NULL,
                price NUMERIC(10, 2) NOT NULL,
                is_pantry BOOLEAN DEFAULT FALSE,
                available BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS tables (
                id SERIAL PRIMARY KEY,
                restaurant_id VARCHAR(64) REFERENCES restaurants(id) ON DELETE CASCADE,
                table_no VARCHAR(50) NOT NULL,
                zone VARCHAR(100) DEFAULT 'Main',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS orders (
                id SERIAL PRIMARY KEY,
                restaurant_id VARCHAR(64) REFERENCES restaurants(id) ON DELETE CASCADE,
                order_type VARCHAR(50) DEFAULT 'Dine-In',
                table_no VARCHAR(20) NOT NULL,
                item_name VARCHAR(255) NOT NULL,
                qty INT NOT NULL,
                price NUMERIC(10, 2) NOT NULL,
                status VARCHAR(50) DEFAULT 'Pending',
                payment VARCHAR(50) DEFAULT 'Unpaid',
                customer_name VARCHAR(100) DEFAULT 'Guest',
                customer_phone VARCHAR(20) DEFAULT 'N/A',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS sales_invoices (
                id SERIAL PRIMARY KEY,
                restaurant_id VARCHAR(64) REFERENCES restaurants(id) ON DELETE CASCADE,
                invoice_no VARCHAR(100) UNIQUE NOT NULL,
                table_no VARCHAR(20),
                grand_total NUMERIC(10, 2) NOT NULL,
                payment_mode VARCHAR(50) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS support_tickets (
                id SERIAL PRIMARY KEY,
                restaurant_id VARCHAR(64) REFERENCES restaurants(id) ON DELETE CASCADE,
                restaurant_name VARCHAR(255),
                phone VARCHAR(20),
                issue_type VARCHAR(100),
                description TEXT,
                status VARCHAR(50) DEFAULT 'Pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_restaurants_id ON restaurants(id);
            CREATE INDEX IF NOT EXISTS idx_restaurants_phone ON restaurants(phone);
            CREATE INDEX IF NOT EXISTS idx_users_email ON restaurant_users(email);
            CREATE INDEX IF NOT EXISTS idx_users_phone ON restaurant_users(phone);
            CREATE INDEX IF NOT EXISTS idx_devices_uuid ON authorized_devices(device_uuid);
            CREATE INDEX IF NOT EXISTS idx_orders_resto ON orders(restaurant_id);
        `);

        // ডিফল্ট প্ল্যান সিড করা
        await pool.query(`
            INSERT INTO subscription_plans (plan_name, price, duration_days, max_staff, description)
            VALUES 
            ('Basic', 399.00, 365, 15, 'Basic Plan: Max 15 Tables, 1 Month History, Digital QR Menu & Billing'),
            ('Pro', 999.00, 365, 17, 'Pro Plan: Max 2 Waiters, 6 Months History, Excel Download, Direct Kitchen Routing'),
            ('Premium', 2999.00, 365, 50, 'Premium Plan: All Features Open, Unlimited Tables & Waiters, Advanced Analytics')
            ON CONFLICT (plan_name) DO NOTHING;
        `);

        console.log("✅ All Enterprise Tables, Indexes & Seed Plans Verified Successfully!");
    } catch (e) {
        console.error("Database initialization error:", e.message);
    }
}
initOrderTrackEnterpriseDB();

// ================= AUTHENTICATION & OTP APIS =================
app.post('/api/auth/send-otp', async (req, res) => {
    const phone = normalizeIdentifier(req.body.phone || req.body.identifier);
    const email = normalizeIdentifier(req.body.email);

    if (!/^\d{10}$/.test(phone)) {
        return res.status(400).json({ error: "Sothik 10 digit-er mobile number din!" });
    }
    if (!email || !email.includes('@')) {
        return res.status(400).json({ error: "Sothik email address din!" });
    }

    try {
        // 1. Prothomei check: Phone number agei registered ache kina
        const phoneExists = await pool.query(
            `SELECT id FROM restaurants WHERE RIGHT(REGEXP_REPLACE(COALESCE(phone, ''), '\\D', '', 'g'), 10) = $1
             UNION
             SELECT restaurant_id AS id FROM restaurant_users WHERE RIGHT(REGEXP_REPLACE(COALESCE(phone, ''), '\\D', '', 'g'), 10) = $1
             LIMIT 1`,
            [phone]
        );

        if (phoneExists.rows.length > 0) {
            return res.status(409).json({
                alreadyRegistered: true,
                field: 'phone',
                error: "Ei phone number diye agei account registered ache! Login page-e pathano hocche..."
            });
        }

        // 2. Check: Email agei registered ache kina
        const emailExists = await pool.query(
            `SELECT id FROM restaurants WHERE LOWER(email) = $1
             UNION
             SELECT restaurant_id AS id FROM restaurant_users WHERE LOWER(email) = $1
             LIMIT 1`,
            [email]
        );

        if (emailExists.rows.length > 0) {
            return res.status(409).json({
                alreadyRegistered: true,
                field: 'email',
                error: "Ei email address diye agei account registered ache! Onno email din ba login korun."
            });
        }

        // 3. Phone ar Email-er jonne alada 6-digit OTP toiri o DB-te save
        const phoneOtp = Math.floor(100000 + Math.random() * 900000).toString();
        const emailOtp = Math.floor(100000 + Math.random() * 900000).toString();
        const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

        await pool.query(
            `INSERT INTO phone_otps (identifier, otp_code, expires_at, verified)
             VALUES ($1, $2, $3, FALSE)
             ON CONFLICT (identifier) DO UPDATE SET otp_code = $2, expires_at = $3, verified = FALSE`,
            [phone, phoneOtp, expiresAt]
        );

        await pool.query(
            `INSERT INTO phone_otps (identifier, otp_code, expires_at, verified)
             VALUES ($1, $2, $3, FALSE)
             ON CONFLICT (identifier) DO UPDATE SET otp_code = $2, expires_at = $3, verified = FALSE`,
            [email, emailOtp, expiresAt]
        );

        // 4. Phone-e SMS pathano (Fast2SMS)
        let smsSent = false;
        if (process.env.SMS_API_KEY) {
            try {
                const axios = require('axios');
                await axios.get('https://www.fast2sms.com/dev/bulkV2', {
                    params: {
                        route: 'q',
                        message: `Your OrderTrack OTP is ${phoneOtp}. Valid for 10 minutes.`,
                        language: 'english',
                        flash: 0,
                        numbers: phone
                    },
                    headers: {
                        'authorization': process.env.SMS_API_KEY,
                        'accept': 'application/json'
                    }
                });
                smsSent = true;
                console.log(`📱 SMS Sent to ${phone}`);
            } catch (smsErr) {
                console.error('❌ Fast2SMS Error:', smsErr.response?.data || smsErr.message);
            }
        } else {
            console.log(`📱 [SMS_API_KEY nei] Phone OTP (${phone}): ${phoneOtp}`);
        }

        // 5. Email-e OTP pathano
        const emailSent = await sendOtpEmail(email, emailOtp);

        res.json({
            success: true,
            smsSent,
            emailSent,
            message: "Apnar Mobile number ar Email-e OTP pathano hoyeche."
        });
    } catch (err) {
        console.error("❌ Send OTP Error:", err.message);
        res.status(500).json({ error: "OTP pathate somossa hoyeche. Abar chesta korun." });
    }
});

app.post('/api/auth/verify-otp', async (req, res) => {
    const phone = normalizeIdentifier(req.body.phone || req.body.identifier);
    const email = normalizeIdentifier(req.body.email);
    const phoneOtp = String(req.body.phoneOtp || req.body.otpCode || '').trim();
    const emailOtp = String(req.body.emailOtp || '').trim();

    if (!phone || !email || !phoneOtp || !emailOtp) {
        return res.status(400).json({ error: "Phone OTP ar Email OTP du-toi dite hobe!" });
    }

    try {
        const phoneRes = await pool.query("SELECT * FROM phone_otps WHERE identifier = $1", [phone]);
        if (phoneRes.rows.length === 0) return res.status(400).json({ error: "Phone OTP khuje pawa jayni ba expire hoye geche!" });
        if (new Date() > new Date(phoneRes.rows[0].expires_at)) return res.status(400).json({ error: "Phone OTP expire hoye geche!" });
        if (String(phoneRes.rows[0].otp_code).trim() !== phoneOtp) return res.status(400).json({ error: "Phone OTP bhul ache!" });

        const emailRes = await pool.query("SELECT * FROM phone_otps WHERE identifier = $1", [email]);
        if (emailRes.rows.length === 0) return res.status(400).json({ error: "Email OTP khuje pawa jayni ba expire hoye geche!" });
        if (new Date() > new Date(emailRes.rows[0].expires_at)) return res.status(400).json({ error: "Email OTP expire hoye geche!" });
        if (String(emailRes.rows[0].otp_code).trim() !== emailOtp) return res.status(400).json({ error: "Email OTP bhul ache!" });

        await pool.query("UPDATE phone_otps SET verified = TRUE WHERE identifier IN ($1, $2)", [phone, email]);

        res.json({ success: true, message: "Phone ar Email du-toi verify hoye geche!" });
    } catch (err) {
        console.error("❌ Verify OTP Error:", err.message);
        res.status(500).json({ error: "OTP verification error." });
    }
});

// ================= PUBLIC PLANS API =================
app.get('/api/public/plans', async (req, res) => {
    try {
        const result = await pool.query("SELECT * FROM subscription_plans ORDER BY price ASC");
        res.json({ success: true, plans: result.rows });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch public plans" });
    }
});

// ================= RESTAURANT REGISTER & ADMIN APIS =================
app.post('/api/restaurant/register', async (req, res) => {
    try {
        const { id, name, phone, email } = req.body;
        if (!id || !name || !phone || !email) {
            return res.status(400).json({ error: "All fields are required." });
        }
        const trialExpiresAt = new Date(Date.now() + 14 * 24 * 60 * 60 * 1000);

        await pool.query(
            `INSERT INTO restaurants (id, name, phone, email, assigned_plan, subscription_status, plan_expires_at) 
             VALUES ($1, $2, $3, $4, 'Basic', 'ACTIVE', $5)
             ON CONFLICT (id) DO UPDATE SET 
             assigned_plan = EXCLUDED.assigned_plan, 
             subscription_status = EXCLUDED.subscription_status, 
             plan_expires_at = EXCLUDED.plan_expires_at`,
            [id, name, phone, email, trialExpiresAt]
        );

        res.json({ success: true, message: "Restaurant registered with trial!", plan_expires_at: trialExpiresAt });
    } catch (err) {
        console.error("Registration Error:", err);
        res.status(500).json({ error: "Registration failed." });
    }
});

// ১. রেস্টুরেন্টের সব সেটিংস ও আসল সাবস্ক্রিপশন ডেটা লোড করা
app.get('/api/restaurant/settings', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.query.restaurantId || '').trim();
    if (!restId) {
        return res.status(400).json({ error: "Restaurant ID পাওয়া যায়নি!" });
    }

    try {
        const result = await pool.query(
            `SELECT id, name, logo_url, phone, email, fssai_no, trade_license,
                    gstin, gst_rate, charge_gst, service_charge_enabled, service_charge_percent,
                    packaging_enabled, packaging_fee, address, upi_id,
                    assigned_plan, subscription_status, plan_expires_at
             FROM restaurants
             WHERE id = $1
             LIMIT 1`,
            [restId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "রেস্টুরেন্ট খুঁজে পাওয়া যায়নি!" });
        }

        res.json({ success: true, restaurant: result.rows[0] });
    } catch (err) {
        console.error("❌ Fetch Settings Error:", err.message);
        res.status(500).json({ error: "সেটিংস লোড করতে সমস্যা হয়েছে।" });
    }
});

// ১. রেস্টুরেন্টের সব সেভ করা ক্যাটাগরি লোড করা
app.get('/api/categories', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.query.restaurantId || '').trim();
    if (!restId) {
        return res.status(400).json({ error: "Restaurant ID pawa jayni!" });
    }

    try {
        const result = await pool.query(
            `SELECT DISTINCT ON (LOWER(BTRIM(name))) name
             FROM (
                 SELECT name FROM menu_categories WHERE restaurant_id = $1 AND BTRIM(COALESCE(name, '')) <> ''
                 UNION ALL
                 SELECT category AS name FROM menu_items WHERE restaurant_id = $1 AND BTRIM(COALESCE(category, '')) <> ''
             ) combined
             ORDER BY LOWER(BTRIM(name)), name ASC`,
            [restId]
        );

        res.json({
            success: true,
            categories: result.rows.map(r => ({ name: r.name }))
        });
    } catch (err) {
        console.error("❌ Fetch Categories Error:", err.message);
        res.status(500).json({ error: "Category load kora jayni." });
    }
});

// ২. নতুন ক্যাটাগরি সেভ করা (ডুপ্লিকেট নাম আটকাবে)
app.post('/api/categories', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.body.restaurantId || '').trim();
    const rawName = String(req.body.name || req.body.category || '').trim().replace(/\s+/g, ' ');

    if (!restId || !rawName) {
        return res.status(400).json({ error: "ক্যাটাগরির নাম দেওয়া বাধ্যতামূলক!" });
    }

    try {
        const dupCheck = await pool.query(
            `SELECT id, name FROM menu_categories
             WHERE restaurant_id = $1 AND LOWER(name) = LOWER($2)
             LIMIT 1`,
            [restId, rawName]
        );

        if (dupCheck.rows.length > 0) {
            return res.status(409).json({
                error: `"${dupCheck.rows[0].name}" ক্যাটাগরি আগে থেকেই আছে!`,
                category: dupCheck.rows[0]
            });
        }

        const inserted = await pool.query(
            `INSERT INTO menu_categories (restaurant_id, name)
             VALUES ($1, $2)
             RETURNING id, name`,
            [restId, rawName]
        );

        res.status(201).json({
            success: true,
            message: `✅ "${rawName}" ক্যাটাগরি সেভ হয়েছে!`,
            category: inserted.rows[0]
        });
    } catch (err) {
        console.error("❌ Save Category Error:", err.message);
        res.status(500).json({ error: "ক্যাটাগরি সেভ করা যায়নি: " + err.message });
    }
});

// 1. Waiter / Kitchen / Billing login hole device session save kora
app.post('/api/staff/devices/register', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.body.restaurantId || '').trim();
    const role = String(req.body.role || '').trim().toLowerCase();
    const deviceId = String(req.body.deviceId || '').trim();
    const deviceName = String(req.body.deviceName || 'Unknown Device').trim().slice(0, 120);
    const staffName = String(req.body.staffName || '').trim().slice(0, 80);

    if (!restId || !['waiter', 'kitchen', 'billing'].includes(role) || !deviceId) {
        return res.status(400).json({ error: "Valid restaurantId, role (waiter/kitchen/billing) ar deviceId dorkar!" });
    }

    try {
        const sessionToken = require('crypto').randomBytes(16).toString('hex');
        const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '')
            .split(',')[0]
            .trim()
            .slice(0, 60);

        const result = await pool.query(
            `INSERT INTO staff_device_sessions
                (restaurant_id, role, device_id, session_token, device_name, staff_name, ip_address, logged_in_at, last_active_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), NOW())
             ON CONFLICT (restaurant_id, role, device_id)
             DO UPDATE SET
                session_token = EXCLUDED.session_token,
                device_name = EXCLUDED.device_name,
                staff_name = COALESCE(NULLIF(EXCLUDED.staff_name, ''), staff_device_sessions.staff_name),
                ip_address = EXCLUDED.ip_address,
                logged_in_at = NOW(),
                last_active_at = NOW()
             RETURNING id, role, device_name, staff_name, session_token, logged_in_at`,
            [restId, role, deviceId, sessionToken, deviceName, staffName || null, ip || null]
        );

        res.json({ success: true, session: result.rows[0] });
    } catch (err) {
        console.error("❌ Register Staff Device Error:", err.message);
        res.status(500).json({ error: "Device register kora jayni." });
    }
});

// 2. Admin Panel-er jonne: Waiter, Kitchen ar Billing-e kotojon login ache tar full list + count
app.get('/api/staff/devices', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.query.restaurantId || '').trim();
    if (!restId) {
        return res.status(400).json({ error: "Restaurant ID pawa jayni!" });
    }

    try {
        const result = await pool.query(
            `SELECT id, role, device_id, device_name, staff_name, ip_address, logged_in_at, last_active_at
             FROM staff_device_sessions
             WHERE restaurant_id = $1
             ORDER BY last_active_at DESC`,
            [restId]
        );

        const devices = result.rows;
        const counts = {
            waiter: devices.filter(d => d.role === 'waiter').length,
            kitchen: devices.filter(d => d.role === 'kitchen').length,
            billing: devices.filter(d => d.role === 'billing').length,
            total: devices.length
        };

        res.json({ success: true, counts, devices });
    } catch (err) {
        console.error("❌ Fetch Staff Devices Error:", err.message);
        res.status(500).json({ error: "Device list load hoyni." });
    }
});

// 3. Waiter / Kitchen / Billing page check korbe: Admin ki ei device-ta delete kore diyeche?
app.get('/api/staff/devices/verify', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.query.restaurantId || '').trim();
    const sessionToken = String(req.query.sessionToken || '').trim();
    const role = String(req.query.role || '').trim().toLowerCase();

    if (!restId || !sessionToken) {
        return res.json({ active: false });
    }

    try {
        const result = await pool.query(
            `UPDATE staff_device_sessions
             SET last_active_at = NOW()
             WHERE restaurant_id = $1 AND session_token = $2 AND ($3 = '' OR role = $3)
             RETURNING id`,
            [restId, sessionToken, role]
        );

        res.json({ active: result.rows.length > 0 });
    } catch (err) {
        console.error("❌ Verify Staff Device Error:", err.message);
        res.status(500).json({ active: true });
    }
});

// 4. Admin panel theke kono ekta ojana device delete / force-logout kora
app.delete('/api/staff/devices/:id', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.query.restaurantId || '').trim();
    const sessionId = parseInt(req.params.id, 10);

    if (!restId || isNaN(sessionId)) {
        return res.status(400).json({ error: "Valid Restaurant ID ar Device Session ID dorkar!" });
    }

    try {
        const result = await pool.query(
            `DELETE FROM staff_device_sessions
             WHERE id = $1 AND restaurant_id = $2
             RETURNING id, role, device_name`,
            [sessionId, restId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Device session khuje pawa jayni." });
        }

        res.json({ success: true, message: "Device login delete kora hoyeche!", removed: result.rows[0] });
    } catch (err) {
        console.error("❌ Delete Staff Device Error:", err.message);
        res.status(500).json({ error: "Device delete kora jayni." });
    }
});

// ২. রেস্টুরেন্টের ব্র্যান্ডিং, লোগো, FSSAI, Trade License, GST, Address, UPI সেভ করা
app.put('/api/restaurant/settings', async (req, res) => {
    const restId = String(req.headers['x-restaurant-id'] || req.body.restaurantId || '').trim();
    if (!restId) {
        return res.status(400).json({ error: "Restaurant ID পাওয়া যায়নি!" });
    }

    const name = String(req.body.name || '').trim();
    const logo_url = String(req.body.logo_url || '').trim();
    const phone = String(req.body.phone || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const fssai_no = String(req.body.fssai_no || '').replace(/\D/g, '').slice(0, 14);
    const trade_license = String(req.body.trade_license || '').trim();
    const gstin = String(req.body.gstin || '').trim().toUpperCase().slice(0, 15);
    const gst_rate = parseFloat(req.body.gst_rate ?? 5.0) || 0;
    const charge_gst = Boolean(req.body.charge_gst);
    const service_charge_enabled = Boolean(req.body.service_charge_enabled);
    const service_charge_percent = parseFloat(req.body.service_charge_percent ?? 5.0) || 0;
    const packaging_enabled = Boolean(req.body.packaging_enabled);
    const packaging_fee = parseFloat(req.body.packaging_fee ?? 15.0) || 0;
    const address = String(req.body.address || '').trim();
    const upi_id = String(req.body.upi_id || '').trim();

    if (!name) {
        return res.status(400).json({ error: "রেস্টুরেন্টের নাম খালি রাখা যাবে না!" });
    }
    if (fssai_no && fssai_no.length !== 14) {
        return res.status(400).json({ error: "FSSAI লাইসেন্স নম্বর অবশ্যই ১৪ সংখ্যার হতে হবে!" });
    }

    try {
        const result = await pool.query(
            `UPDATE restaurants
             SET name = $1,
                 logo_url = $2,
                 phone = $3,
                 email = $4,
                 fssai_no = $5,
                 trade_license = $6,
                 gstin = $7,
                 gst_rate = $8,
                 charge_gst = $9,
                 service_charge_enabled = $10,
                 service_charge_percent = $11,
                 packaging_enabled = $12,
                 packaging_fee = $13,
                 address = $14,
                 upi_id = $15
             WHERE id = $16
             RETURNING id, name, logo_url, phone, email, fssai_no, trade_license,
                       gstin, gst_rate, charge_gst, service_charge_enabled, service_charge_percent,
                       packaging_enabled, packaging_fee, address, upi_id,
                       assigned_plan, subscription_status, plan_expires_at`,
            [
                name, logo_url || null, phone, email, fssai_no || null, trade_license || null,
                gstin || null, gst_rate, charge_gst, service_charge_enabled, service_charge_percent,
                packaging_enabled, packaging_fee, address || null, upi_id || null, restId
            ]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "রেস্টুরেন্ট খুঁজে পাওয়া যায়নি!" });
        }

        res.json({
            success: true,
            message: "✅ রেস্টুরেন্টের সব তথ্য ও GST সেটিংস সেভ হয়েছে!",
            restaurant: result.rows[0]
        });
    } catch (err) {
        console.error("❌ Update Settings Error:", err.message);
        res.status(500).json({ error: "সেটিংস সেভ করতে সমস্যা হয়েছে: " + err.message });
    }
});

app.post('/api/admin/update-subscription', async (req, res) => {
    try {
        const { admin_secret, restaurant_id, assigned_plan, plan_expires_at, subscription_status } = req.body;
        if (admin_secret !== process.env.SUPER_ADMIN_SECRET) {
            return res.status(403).json({ error: "Unauthorized Super Admin Action!" });
        }

        await pool.query(
            `UPDATE restaurants 
             SET assigned_plan = COALESCE($1, assigned_plan), 
                 plan_expires_at = COALESCE($2, plan_expires_at), 
                 subscription_status = COALESCE($3, subscription_status) 
             WHERE id = $4`,
            [assigned_plan, plan_expires_at, subscription_status, restaurant_id]
        );

        res.json({ success: true, message: `Subscription updated for restaurant ID: ${restaurant_id}` });
    } catch (err) {
        console.error("Admin Update Error:", err);
        res.status(500).json({ error: "Failed to update subscription." });
    }
});

const verifySuperAdmin = (req, res, next) => {
    const adminSecret = req.headers['x-admin-secret'] || req.body.admin_secret;
    if (!adminSecret || adminSecret !== process.env.SUPER_ADMIN_SECRET) {
        return res.status(403).json({ error: "Access Denied: Invalid Super Admin Secret!" });
    }
    next();
};

app.get('/api/admin/stats', verifySuperAdmin, async (req, res) => {
    try {
        const totalRestaurants = await pool.query("SELECT COUNT(*) FROM restaurants");
        const activeSubscriptions = await pool.query("SELECT COUNT(*) FROM restaurants WHERE subscription_status = 'ACTIVE' AND plan_expires_at > NOW()");
        res.json({
            success: true,
            stats: {
                total_restaurants: parseInt(totalRestaurants.rows[0].count),
                active_subscriptions: parseInt(activeSubscriptions.rows[0].count)
            }
        });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch admin stats." });
    }
});

// ================= AUTHENTICATION LOGIN & REGISTER =================
app.post('/api/auth/register', async (req, res) => {
    const restaurantName = req.body.restaurantName?.trim();
    const logoUrl = (req.body.restaurantLogo || req.body.logo_url || '').trim();
    const phone = normalizeIdentifier(req.body.phone);
    const email = normalizeIdentifier(req.body.email);
    const password = req.body.password;
    const quickPin = String(req.body.quickPin || req.body.pin || '').trim();

    const allowedPlans = ['Starter', 'Professional', 'Enterprise', 'Basic'];
    const rawPlan = String(req.body.plan || 'Professional').trim();
    const assignedPlan = allowedPlans.find(p => p.toLowerCase() === rawPlan.toLowerCase()) || 'Professional';

    if (!restaurantName || !phone || !email || !password) {
        return res.status(400).json({ error: "All required fields must be filled!" });
    }

    if (!isStrongPassword(password)) {
        return res.status(400).json({
            error: "Password must be at least 8 characters and include uppercase, lowercase, number, and special character (@$!%*?&#)."
        });
    }

    if (!/^\d{4}$/.test(quickPin)) {
        return res.status(400).json({ error: "Quick Unlock PIN must be exactly 4 digits (0-9)!" });
    }

    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        const existingCheck = await client.query(
            "SELECT id FROM restaurants WHERE phone = $1 OR LOWER(email) = $2",
            [phone, email]
        );
        if (existingCheck.rows.length > 0) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: "Number or email is already registered!" });
        }

        const otpCheck = await client.query(
            "SELECT identifier, verified FROM phone_otps WHERE identifier IN ($1, $2)",
            [phone, email]
        );
        const phoneVerified = otpCheck.rows.some(r => r.identifier === phone && r.verified);
        const emailVerified = otpCheck.rows.some(r => r.identifier === email && r.verified);

        if (!phoneVerified || !emailVerified) {
            await client.query('ROLLBACK');
            return res.status(400).json({ error: "Phone ar Email du-toi OTP diye verify korte hobe!" });
        }

        const restaurantId = 'REST_' + Date.now().toString(36);
        const salt = await bcrypt.genSalt(10);
        const passwordHash = await bcrypt.hash(password, salt);
        const quickPinHash = await bcrypt.hash(quickPin, salt);
        const trialExpiresAt = new Date(Date.now() + 14 * 24 * 60 * 60 * 1000);

        await client.query(
            `INSERT INTO restaurants (id, name, logo_url, phone, email, subscription_status, assigned_plan, plan_expires_at)
             VALUES ($1, $2, $3, $4, $5, 'ACTIVE', $6, $7)`,
            [restaurantId, restaurantName, logoUrl || null, phone, email, assignedPlan, trialExpiresAt]
        );

        await client.query(
            `INSERT INTO restaurant_users (restaurant_id, email, phone, password_hash, quick_pin_hash, role)
             VALUES ($1, $2, $3, $4, $5, 'MasterAdmin')`,
            [restaurantId, email, phone, passwordHash, quickPinHash]
        );

        await client.query("DELETE FROM phone_otps WHERE identifier IN ($1, $2)", [phone, email]);
        await client.query('COMMIT');

        const token = jwt.sign(
            { email, restaurantId, role: 'MasterAdmin' },
            process.env.JWT_SECRET,
            { expiresIn: '15d' }
        );

        res.status(201).json({
            success: true,
            token,
            restaurantId,
            restaurantName,
            logoUrl,
            plan: assignedPlan,
            subscriptionStatus: 'ACTIVE',
            planExpiresAt: trialExpiresAt,
            message: "Registration successful!"
        });
    } catch (err) {
        await client.query('ROLLBACK');
        console.error("❌ Register Error:", err.message);
        res.status(500).json({ error: "Registration error: " + err.message });
    } finally {
        client.release();
    }
});

app.post('/api/auth/login', async (req, res) => {
    const identifier = normalizeIdentifier(req.body.identifier || req.body.email || req.body.phone);
    const password = req.body.password;

    if (!identifier || !password) {
        return res.status(400).json({ error: "Email/Phone and password are required!" });
    }

    try {
        const userRes = await pool.query(
            `SELECT u.*, r.name AS restaurant_name, r.logo_url, r.assigned_plan, r.subscription_status, r.plan_expires_at
             FROM restaurant_users u
             LEFT JOIN restaurants r ON r.id = u.restaurant_id
             WHERE LOWER(u.email) = $1 OR RIGHT(REGEXP_REPLACE(COALESCE(u.phone, ''), '\\D', '', 'g'), 10) = $1`,
            [identifier]
        );

        if (userRes.rows.length === 0) {
            return res.status(400).json({ error: "User not found!" });
        }

        const user = userRes.rows[0];
        const isMatch = await bcrypt.compare(password, user.password_hash);
        if (!isMatch) {
            return res.status(400).json({ error: "Incorrect password!" });
        }

        const token = jwt.sign(
            { email: user.email, restaurantId: user.restaurant_id, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: '15d' }
        );

        res.json({
            success: true,
            token,
            restaurantId: user.restaurant_id,
            role: user.role,
            restaurantName: user.restaurant_name || '',
            logoUrl: user.logo_url || '',
            plan: user.assigned_plan || 'Professional',
            subscriptionStatus: user.subscription_status || 'ACTIVE',
            planExpiresAt: user.plan_expires_at || null
        });
    } catch (err) {
        console.error("❌ Login Error:", err.message);
        res.status(500).json({ error: "Login error encountered." });
    }
});

// ৪ সংখ্যার Quick PIN দিয়ে লগইন / আনলক রাউট
app.post('/api/auth/pin-login', async (req, res) => {
    const identifier = normalizeIdentifier(req.body.identifier || req.body.email || req.body.phone);
    const restaurantId = String(req.body.restaurantId || '').trim();
    const pin = String(req.body.pin || req.body.quickPin || '').trim();

    if ((!identifier && !restaurantId) || !/^\d{4}$/.test(pin)) {
        return res.status(400).json({ error: "Valid account and 4-digit PIN are required!" });
    }

    try {
        const userRes = restaurantId
            ? await pool.query(
                `SELECT u.*, r.name AS restaurant_name, r.logo_url, r.assigned_plan, r.subscription_status, r.plan_expires_at
                 FROM restaurant_users u
                 LEFT JOIN restaurants r ON r.id = u.restaurant_id
                 WHERE u.restaurant_id = $1 AND u.role = 'MasterAdmin' LIMIT 1`,
                [restaurantId]
            )
            : await pool.query(
                `SELECT u.*, r.name AS restaurant_name, r.logo_url, r.assigned_plan, r.subscription_status, r.plan_expires_at
                 FROM restaurant_users u
                 LEFT JOIN restaurants r ON r.id = u.restaurant_id
                 WHERE LOWER(u.email) = $1 OR RIGHT(REGEXP_REPLACE(COALESCE(u.phone, ''), '\\D', '', 'g'), 10) = $1 LIMIT 1`,
                [identifier]
            );

        if (userRes.rows.length === 0) {
            return res.status(400).json({ error: "Account not found!" });
        }

        const user = userRes.rows[0];
        if (!user.quick_pin_hash) {
            return res.status(400).json({ error: "Quick PIN is not set for this account. Please login with password." });
        }

        const isPinValid = await bcrypt.compare(pin, user.quick_pin_hash);
        if (!isPinValid) {
            return res.status(400).json({ error: "Incorrect 4-digit PIN!" });
        }

        const token = jwt.sign(
            { email: user.email, restaurantId: user.restaurant_id, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: '15d' }
        );

        res.json({
            success: true,
            token,
            restaurantId: user.restaurant_id,
            role: user.role,
            restaurantName: user.restaurant_name || '',
            logoUrl: user.logo_url || '',
            plan: user.assigned_plan || 'Professional',
            subscriptionStatus: user.subscription_status || 'ACTIVE',
            planExpiresAt: user.plan_expires_at || null
        });
    } catch (err) {
        console.error("❌ PIN Login Error:", err.message);
        res.status(500).json({ error: "PIN verification failed." });
    }
});

// ১. পাসওয়ার্ড রিসেট / চেঞ্জ করার জন্য রেজিস্টার্ড অ্যাকাউন্টে OTP পাঠানো
app.post('/api/auth/reset-otp', async (req, res) => {
    const identifier = normalizeIdentifier(req.body.identifier || req.body.phone || req.body.email);
    if (!identifier) {
        return res.status(400).json({ error: "রেজিস্টার্ড মোবাইল নম্বর বা ইমেইল দিন!" });
    }

    try {
        const userRes = await pool.query(
            `SELECT id, email, phone FROM restaurant_users
             WHERE LOWER(email) = $1 OR RIGHT(REGEXP_REPLACE(COALESCE(phone, ''), '\\D', '', 'g'), 10) = $1
             LIMIT 1`,
            [identifier]
        );

        if (userRes.rows.length === 0) {
            return res.status(404).json({ error: "এই নম্বর বা ইমেইলে কোনো অ্যাকাউন্ট পাওয়া যায়নি!" });
        }

        const user = userRes.rows[0];
        const otpCode = Math.floor(100000 + Math.random() * 900000).toString();
        const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

        await pool.query(
            `INSERT INTO phone_otps (identifier, otp_code, expires_at, verified)
             VALUES ($1, $2, $3, FALSE)
             ON CONFLICT (identifier) DO UPDATE SET otp_code = $2, expires_at = $3, verified = FALSE`,
            [identifier, otpCode, expiresAt]
        );

        // ইমেইল হলে ইমেইলে, ফোন হলে SMS (এবং ব্যাকআপ হিসেবে রেজিস্টার্ড ইমেইলে) OTP যাবে
        if (identifier.includes('@')) {
            await sendOtpEmail(identifier, otpCode);
        } else {
            if (process.env.SMS_API_KEY) {
                try {
                    const axios = require('axios');
                    await axios.get('https://www.fast2sms.com/dev/bulkV2', {
                        params: {
                            route: 'q',
                            message: `Your OrderTrack Password Reset OTP is ${otpCode}. Valid for 10 minutes.`,
                            language: 'english',
                            flash: 0,
                            numbers: identifier
                        },
                        headers: {
                            'authorization': process.env.SMS_API_KEY,
                            'accept': 'application/json'
                        }
                    });
                } catch (smsErr) {
                    console.error('❌ Reset SMS Error:', smsErr.response?.data || smsErr.message);
                }
            }
            if (user.email) {
                await sendOtpEmail(user.email, otpCode);
            }
        }

        res.json({ success: true, message: "আপনার রেজিস্টার্ড মোবাইল/ইমেইলে OTP পাঠানো হয়েছে।" });
    } catch (err) {
        console.error("❌ Reset OTP Error:", err.message);
        res.status(500).json({ error: "OTP পাঠানো যায়নি। আবার চেষ্টা করুন।" });
    }
});

// ২. পাসওয়ার্ড বদলানো (পুরনো পাসওয়ার্ড অথবা OTP — দুটো মোডেই কাজ করবে) + ঐচ্ছিক নতুন 4-digit PIN
app.post('/api/auth/change-password', async (req, res) => {
    const identifier = normalizeIdentifier(req.body.identifier || req.body.phone || req.body.email);
    const mode = req.body.mode === 'otp' ? 'otp' : 'password';
    const currentPassword = req.body.currentPassword || '';
    const otpCode = String(req.body.otpCode || '').trim();
    const newPassword = req.body.newPassword || '';
    const newPin = String(req.body.newPin || '').trim();

    if (!identifier || !newPassword) {
        return res.status(400).json({ error: "মোবাইল/ইমেইল এবং নতুন পাসওয়ার্ড দেওয়া বাধ্যতামূলক!" });
    }

    if (!isStrongPassword(newPassword)) {
        return res.status(400).json({
            error: "দুর্বল পাসওয়ার্ড! কমপক্ষে ৮ অক্ষর দিন এবং ১টি বড় হাতের (A-Z), ১টি ছোট হাতের (a-z), ১টি সংখ্যা (0-9) ও ১টি স্পেশাল চিহ্ন (@#$%&) রাখুন।"
        });
    }

    if (newPin && !/^\d{4}$/.test(newPin)) {
        return res.status(400).json({ error: "Quick Unlock PIN অবশ্যই ৪ সংখ্যার (0-9) হতে হবে!" });
    }

    try {
        const userRes = await pool.query(
            `SELECT * FROM restaurant_users
             WHERE LOWER(email) = $1 OR RIGHT(REGEXP_REPLACE(COALESCE(phone, ''), '\\D', '', 'g'), 10) = $1
             LIMIT 1`,
            [identifier]
        );

        if (userRes.rows.length === 0) {
            return res.status(404).json({ error: "এই অ্যাকাউন্টটি খুঁজে পাওয়া যায়নি!" });
        }

        const user = userRes.rows[0];

        if (mode === 'password') {
            if (!currentPassword) {
                return res.status(400).json({ error: "পুরনো পাসওয়ার্ড দিন!" });
            }
            const isMatch = await bcrypt.compare(currentPassword, user.password_hash);
            if (!isMatch) {
                return res.status(400).json({ error: "পুরনো পাসওয়ার্ড ভুল আছে!" });
            }
        } else {
            if (!/^\d{6}$/.test(otpCode)) {
                return res.status(400).json({ error: "সঠিক ৬ সংখ্যার OTP দিন!" });
            }
            const otpRes = await pool.query("SELECT * FROM phone_otps WHERE identifier = $1", [identifier]);
            if (otpRes.rows.length === 0) {
                return res.status(400).json({ error: "OTP পাওয়া যায়নি বা এক্সপায়ার হয়ে গেছে!" });
            }
            if (new Date() > new Date(otpRes.rows[0].expires_at)) {
                return res.status(400).json({ error: "OTP-এর মেয়াদ শেষ হয়ে গেছে! নতুন OTP নিন।" });
            }
            if (String(otpRes.rows[0].otp_code).trim() !== otpCode) {
                return res.status(400).json({ error: "ভুল OTP কোড!" });
            }
        }

        const salt = await bcrypt.genSalt(10);
        const newPassHash = await bcrypt.hash(newPassword, salt);

        if (newPin) {
            const newPinHash = await bcrypt.hash(newPin, salt);
            await pool.query(
                "UPDATE restaurant_users SET password_hash = $1, quick_pin_hash = $2 WHERE id = $3",
                [newPassHash, newPinHash, user.id]
            );
        } else {
            await pool.query(
                "UPDATE restaurant_users SET password_hash = $1 WHERE id = $2",
                [newPassHash, user.id]
            );
        }

        if (mode === 'otp') {
            await pool.query("DELETE FROM phone_otps WHERE identifier = $1", [identifier]);
        }

        res.json({ success: true, message: "✅ পাসওয়ার্ড সফলভাবে পরিবর্তন হয়েছে! এখন নতুন পাসওয়ার্ড দিয়ে লগইন করুন।" });
    } catch (err) {
        console.error("❌ Change Password Error:", err.message);
        res.status(500).json({ error: "পাসওয়ার্ড পরিবর্তন করা যায়নি।" });
    }
});

// ================= PUBLIC QR MENU & ORDERING APIS =================
app.get('/api/public/menu/:restaurantId', async (req, res) => {
    try {
        const result = await pool.query("SELECT * FROM menu_items WHERE restaurant_id = $1 AND available = TRUE ORDER BY category, id", [req.params.restaurantId]);
        res.json({ success: true, menu: result.rows });
    } catch (err) {
        res.status(500).json({ error: "Menu fetch error." });
    }
});

// Customer QR page theke Restaurant Name ar Logo anar public API
app.get('/api/public/restaurant-info', async (req, res) => {
    try {
        const restId = String(
            req.query.restaurantId ||
            req.query.restId ||
            req.query.r ||
            req.headers['x-restaurant-id'] ||
            ''
        ).trim();

        const allRests = await pool.query(`SELECT * FROM restaurants ORDER BY id ASC`);
        let rest = null;

        if (restId) {
            rest = allRests.rows.find(r =>
                String(r.id ?? '') === restId || String(r.restaurant_id ?? '') === restId
            );
        } else if (allRests.rows.length > 0) {
            // Purono QR code-e restId na thakle active restaurant fallback nebe
            rest = allRests.rows[allRests.rows.length - 1];
        }

        if (!rest) {
            return res.status(404).json({ error: 'Restaurant pawa jayni!' });
        }

        const resolvedId = String(rest.restaurant_id || rest.id);

        res.json({
            success: true,
            restaurantId: resolvedId,
            name: rest.restaurant_name || rest.name || rest.business_name || 'Restaurant',
            logo: rest.logo_url || rest.logo || rest.brand_logo || '',
            upiId: rest.upi_id || rest.upi || '',
            gstEnabled: Boolean(rest.gst_enabled),
            gstPercent: Number(rest.gst_percent || 0)
        });
    } catch (err) {
        console.error('Public restaurant-info error:', err.message);
        res.status(500).json({ error: 'Restaurant info load hoyni.' });
    }
});

// Order Place Route (Dine-In + Parcel + Pantry Direct-to-Waiter support)
app.post(['/api/orders', '/api/public/orders'], async (req, res) => {
    const restaurantId = String(
        req.body.restaurantId ||
        req.body.restaurant_id ||
        req.body.restId ||
        req.query.restaurantId ||
        req.headers['x-restaurant-id'] ||
        ''
    ).trim();

    const rawTable = String(req.body.tableNo ?? req.body.table_no ?? req.body.table ?? '1').trim();
    const orderTypeRaw = String(req.body.orderType || req.body.order_type || '').trim();
    const isParcel = Boolean(
        req.body.is_parcel === true ||
        req.body.isParcel === true ||
        /parcel|takeaway|take-away|packing/i.test(orderTypeRaw) ||
        /^parcel/i.test(rawTable)
    );

    const orderType = isParcel ? 'Parcel' : 'Dine-In';
    const customerName = String(req.body.customerName || req.body.customer_name || req.body.name || '').trim() || 'Guest';
    const customerPhone = String(req.body.customerPhone || req.body.customer_phone || req.body.phone || '').trim() || 'N/A';
    const notes = String(req.body.notes || req.body.special_instructions || '').trim();
    const paymentMode = String(req.body.payment_mode || req.body.paymentMode || 'Cash').trim();

    let tableNo = rawTable || '1';
    if (isParcel && !/^parcel-/i.test(tableNo)) {
        const cleanTag = (/^(parcel|counter|takeaway|1)$/i.test(tableNo))
            ? (customerName !== 'Guest' ? customerName : String(Math.floor(100 + Math.random() * 900)))
            : tableNo;
        tableNo = `PARCEL-${cleanTag}`;
    }

    let items = req.body.items;
    if (!Array.isArray(items) || items.length === 0) {
        if (req.body.item_name || req.body.name) {
            items = [{
                name: req.body.item_name || req.body.name,
                qty: req.body.qty || req.body.quantity || 1,
                price: req.body.price,
                is_pantry: req.body.is_pantry,
                isPantry: req.body.isPantry,
                station: req.body.station || req.body.station_routing
            }];
        }
    }

    if (!restaurantId || !items || items.length === 0) {
        return res.status(400).json({ error: "Missing required order data (restaurantId or items)!" });
    }

    try {
        // মেনু টেবিল থেকে কোন আইটেম Pantry আর কোনটা Kitchen তা চেক করা
        const pantryLookup = {};
        try {
            const menuRes = await pool.query(`SELECT * FROM menu_items WHERE restaurant_id = $1`, [restaurantId]);
            menuRes.rows.forEach(m => {
                const key = String(m.name || '').trim().toLowerCase();
                if (key) {
                    const stRaw = String(m.station_routing || m.station || m.department || '').toLowerCase();
                    pantryLookup[key] = Boolean(m.is_pantry === true || /pantry|bar|counter|waiter|cold/i.test(stRaw));
                }
            });
        } catch {}

        const insertedOrders = [];
        for (const item of items) {
            const itemName = String(item.name || item.item_name || 'Item').trim();
            const qty = Number(item.qty || item.quantity || 1) || 1;
            // ফ্রন্টএন্ড থেকে একক আইটেমের ক্ষেত্রে price আগেই (price * qty) হিসেবে আসে, আর items অ্যারে এলে unitPrice * qty হয়
            const rawPrice = Number(item.price ?? 0) || 0;
            const totalLinePrice = Array.isArray(req.body.items)
                ? Math.round(rawPrice * qty * 100) / 100
                : Math.round(rawPrice * 100) / 100;

            const isPantry = Boolean(
                item.is_pantry === true ||
                item.isPantry === true ||
                req.body.is_pantry === true ||
                /pantry|bar|counter|waiter|cold/i.test(String(item.station || '')) ||
                pantryLookup[itemName.toLowerCase()] === true
            );

            const station = isPantry ? 'Pantry' : 'Kitchen';

            const result = await pool.query(
                `INSERT INTO orders (
                    restaurant_id, table_no, item_name, qty, price, status, payment,
                    customer_name, customer_phone, is_pantry, is_parcel, notes, payment_mode, order_type, station
                 )
                 VALUES ($1, $2, $3, $4, $5, 'Pending', 'Unpaid', $6, $7, $8, $9, $10, $11, $12, $13)
                 RETURNING *`,
                [
                    restaurantId, tableNo, itemName, qty, totalLinePrice,
                    customerName, customerPhone, isPantry, isParcel, notes, paymentMode, orderType, station
                ]
            );
            insertedOrders.push(result.rows[0]);
        }

        if (typeof io !== 'undefined') {
            const payload = { tableNo, orderType, isParcel, orders: insertedOrders };
            io.to(`resto_${restaurantId}`).emit('new_order_placed', payload);
            io.to(restaurantId).emit('new_order_placed', payload);
        }

        res.status(201).json({ success: true, orders: insertedOrders });
    } catch (err) {
        console.error('Order placement error:', err);
        res.status(500).json({ error: "Order placement error.", details: err.message });
    }
});

//==================== SPLIT TABLE ==============================
let tableSplitsReady = false;

function normalizeSplitBaseServer(raw) {
    return String(raw ?? '')
        .replace(/^table\s*/i, '')
        .replace(/^t(?=\d)/i, '')
        .trim();
}

async function ensureTableSplitsSchema() {
    if (tableSplitsReady) return;
    // 'pool' er jaygay tomar server.js-er working DB variable naam bosao
    await pool.query(`
        CREATE TABLE IF NOT EXISTS table_splits (
            id SERIAL PRIMARY KEY,
            restaurant_id TEXT NOT NULL,
            parent_table TEXT NOT NULL,
            split_name TEXT NOT NULL,
            is_running_locked BOOLEAN NOT NULL DEFAULT FALSE,
            UNIQUE (restaurant_id, split_name)
        )
    `);
    await pool.query(`
        ALTER TABLE table_splits
        ADD COLUMN IF NOT EXISTS is_running_locked BOOLEAN NOT NULL DEFAULT FALSE
    `);
    tableSplitsReady = true;
}

app.get('/api/tables/splits', async (req, res) => {
    try {
        await ensureTableSplitsSchema();
        const restId = String(req.headers['x-restaurant-id'] || req.query.restaurantId || '').trim();
        const parentTable = normalizeSplitBaseServer(req.query.table || '');
        if (!restId) return res.status(400).json({ error: 'restaurantId missing' });

        const result = parentTable
            ? await pool.query(
                `SELECT parent_table, split_name, is_running_locked
                 FROM table_splits
                 WHERE restaurant_id = $1 AND parent_table = $2
                 ORDER BY split_name ASC`,
                [restId, parentTable]
            )
            : await pool.query(
                `SELECT parent_table, split_name, is_running_locked
                 FROM table_splits
                 WHERE restaurant_id = $1
                 ORDER BY parent_table, split_name ASC`,
                [restId]
            );

        const rows = result.rows || [];
        const lockedRow = parentTable ? rows.find(r => r.is_running_locked === true) : null;
        const availableSplits = parentTable
            ? rows.filter(r => !r.is_running_locked).map(r => r.split_name)
            : [];

        res.json({
            splits: rows,
            parentTable: parentTable || null,
            lockedSplit: lockedRow ? lockedRow.split_name : null,
            availableSplits
        });
    } catch (err) {
        console.error('GET /api/tables/splits error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/tables/split', async (req, res) => {
    try {
        await ensureTableSplitsSchema();
        const restId = String(req.headers['x-restaurant-id'] || req.body?.restaurantId || '').trim();
        const parentTable = normalizeSplitBaseServer(req.body?.parentTable || '');
        const cleanSplits = Array.from(
            new Set(
                (Array.isArray(req.body?.splits) ? req.body.splits : [])
                    .map(s => String(s || '').trim())
                    .filter(Boolean)
            )
        ).sort();

        if (!restId || !parentTable || cleanSplits.length < 2) {
            return res.status(400).json({ error: 'Invalid split payload' });
        }

        const firstSplit = cleanSplits[0]; // e.g. '1A'

        // Age thekei 1A locked chhilo kina (2-way theke 3-way split korar khetre)
        const existingRes = await pool.query(
            `SELECT split_name, is_running_locked
             FROM table_splits
             WHERE restaurant_id = $1 AND parent_table = $2`,
            [restId, parentTable]
        );
        const alreadyLocked = (existingRes.rows || []).some(
            r => r.split_name === firstSplit && r.is_running_locked === true
        );

        // Parent table-e running order thakle segulo 1A-te shift koro
        // NOTE: Tomar orders table ba column naam alada hole nicher 2-to query update koro
        let migratedOrders = 0;
        const moveOrdersRes = await pool.query(
            `UPDATE orders
             SET table_no = $1
             WHERE restaurant_id = $2
               AND UPPER(REGEXP_REPLACE(TRIM(table_no::text), '^T', '', 'i')) = UPPER($3)
               AND LOWER(COALESCE(status, '')) NOT IN ('completed', 'voided', 'cancelled', 'canceled', 'closed')`,
            [firstSplit, restId, parentTable]
        );
        migratedOrders = moveOrdersRes.rowCount || 0;

        // Active calls-o (bill request etc.) 1A-te shift koro (calls table na thakle crash korbe na)
        try {
            await pool.query(
                `UPDATE calls
                 SET table_no = $1
                 WHERE restaurant_id = $2
                   AND UPPER(REGEXP_REPLACE(TRIM(table_no::text), '^T', '', 'i')) = UPPER($3)
                   AND LOWER(COALESCE(status, 'pending')) NOT IN ('resolved', 'completed', 'done')`,
                [firstSplit, restId, parentTable]
            );
        } catch (callErr) {
            console.warn('Calls migration skipped:', callErr.message);
        }

        const lockFirstSplit = alreadyLocked || migratedOrders > 0 || req.body?.wasRunning === true;

        // Bad dewa purono sub-table row delete koro
        await pool.query(
            `DELETE FROM table_splits
             WHERE restaurant_id = $1
               AND parent_table = $2
               AND NOT (split_name = ANY($3::text[]))`,
            [restId, parentTable, cleanSplits]
        );

        for (let i = 0; i < cleanSplits.length; i++) {
            const splitName = cleanSplits[i];
            const isLocked = lockFirstSplit && i === 0;
            await pool.query(
                `INSERT INTO table_splits (restaurant_id, parent_table, split_name, is_running_locked)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (restaurant_id, split_name)
                 DO UPDATE SET parent_table = EXCLUDED.parent_table,
                               is_running_locked = EXCLUDED.is_running_locked`,
                [restId, parentTable, splitName, isLocked]
            );
        }

        res.json({
            ok: true,
            parentTable,
            splits: cleanSplits,
            migratedTo: lockFirstSplit ? firstSplit : null,
            migratedOrders,
            lockedSplit: lockFirstSplit ? firstSplit : null
        });
    } catch (err) {
        console.error('POST /api/tables/split error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/tables/split/merge', async (req, res) => {
    try {
        await ensureTableSplitsSchema();
        const restId = String(req.headers['x-restaurant-id'] || req.body?.restaurantId || '').trim();
        const parentTable = normalizeSplitBaseServer(req.body?.parentTable || '');
        if (!restId || !parentTable) {
            return res.status(400).json({ error: 'Missing params' });
        }

        const existingRes = await pool.query(
            `SELECT split_name FROM table_splits WHERE restaurant_id = $1 AND parent_table = $2`,
            [restId, parentTable]
        );
        const subNames = Array.from(
            new Set([
                ...(existingRes.rows || []).map(r => String(r.split_name).trim()),
                ...(Array.isArray(req.body?.splits) ? req.body.splits.map(s => String(s).trim()) : [])
            ].filter(Boolean))
        );

        let movedBack = 0;
        if (subNames.length > 0) {
            const normSubs = subNames.map(s => s.replace(/^T/i, '').toUpperCase());
            const moveBackRes = await pool.query(
                `UPDATE orders
                 SET table_no = $1
                 WHERE restaurant_id = $2
                   AND UPPER(REGEXP_REPLACE(TRIM(table_no::text), '^T', '', 'i')) = ANY($3::text[])
                   AND LOWER(COALESCE(status, '')) NOT IN ('completed', 'voided', 'cancelled', 'canceled', 'closed')`,
                [parentTable, restId, normSubs]
            );
            movedBack = moveBackRes.rowCount || 0;

            try {
                await pool.query(
                    `UPDATE calls
                     SET table_no = $1
                     WHERE restaurant_id = $2
                       AND UPPER(REGEXP_REPLACE(TRIM(table_no::text), '^T', '', 'i')) = ANY($3::text[])
                       AND LOWER(COALESCE(status, 'pending')) NOT IN ('resolved', 'completed', 'done')`,
                    [parentTable, restId, normSubs]
                );
            } catch (callErr) {
                console.warn('Calls merge skipped:', callErr.message);
            }
        }

        await pool.query(
            `DELETE FROM table_splits WHERE restaurant_id = $1 AND parent_table = $2`,
            [restId, parentTable]
        );

        res.json({ ok: true, parentTable, movedBack });
    } catch (err) {
        console.error('POST /api/tables/split/merge error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/tables/split/:splitName', async (req, res) => {
    try {
        await ensureTableSplitsSchema();
        const restId = String(req.headers['x-restaurant-id'] || req.query.restaurantId || '').trim();
        const splitName = String(req.params.splitName || '').trim();
        if (!restId || !splitName) return res.status(400).json({ error: 'Missing params' });

        await pool.query(
            'DELETE FROM table_splits WHERE restaurant_id = $1 AND split_name = $2',
            [restId, splitName]
        );
        res.json({ ok: true });
    } catch (err) {
        console.error('DELETE /api/tables/split error:', err);
        res.status(500).json({ error: err.message });
    }
});


// ==================== ZONE MANAGEMENT APIS ====================
const getZonesHandler = async (req, res) => {
    try {
        const restaurantId = req.headers['x-restaurant-id'] || req.params.restaurantId;
        let zonesSet = new Set(['Main Dining']); // ডিফল্ট জোন

        // ১. zones টেবিল থেকে জোন আনার চেষ্টা
        try {
            const zoneResult = await pool.query(
                "SELECT zone_name FROM zones WHERE restaurant_id = $1",
                [restaurantId]
            );
            zoneResult.rows.forEach(r => { if (r.zone_name) zonesSet.add(r.zone_name); });
        } catch (e) {
            // টেবিল না থাকলে ইগনোর করবে
        }

        // ২. tables টেবিল থেকে DISTINCT জোন আনার চেষ্টা
        try {
            const tableResult = await pool.query(
                "SELECT DISTINCT zone FROM tables WHERE restaurant_id = $1",
                [restaurantId]
            );
            tableResult.rows.forEach(r => { if (r.zone) zonesSet.add(r.zone); });
        } catch (e) {
            // ইগনোর করবে
        }

        const zones = Array.from(zonesSet).filter(Boolean);
        res.json({ success: true, zones: zones.length > 0 ? zones : ['Main Dining'] });
    } catch (err) {
        console.error("❌ Fetch Zones Error:", err.message);
        res.json({ success: true, zones: ['Main Dining'] });
    }
};

app.get('/api/zones', verifySubscription, getZonesHandler);
app.get('/api/zones/:restaurantId', verifySubscription, getZonesHandler);

app.post('/api/zones', verifySubscription, async (req, res) => {
    try {
        const zoneName = req.body?.zone || req.body?.zone_name || req.body?.name;
        const restaurantId = req.headers['x-restaurant-id'];

        if (!zoneName) {
            return res.status(400).json({ error: "Zone name is required." });
        }

        // ডাটাবেজে zones টেবিল না থাকলে অটোমেটিক তৈরি করে নেওয়া
        try {
            await pool.query(`
                CREATE TABLE IF NOT EXISTS zones (
                    id SERIAL PRIMARY KEY,
                    restaurant_id VARCHAR(255),
                    zone_name VARCHAR(255),
                    UNIQUE(restaurant_id, zone_name)
                )
            `);
            await pool.query(
                "INSERT INTO zones (restaurant_id, zone_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                [restaurantId, zoneName]
            );
        } catch (dbErr) {
            console.error("Zone DB Insert Notice:", dbErr.message);
        }

        res.json({ success: true, message: "Zone added successfully.", zone: zoneName });
    } catch (err) {
        console.error("❌ Add Zone Error:", err.message);
        res.status(500).json({ error: "Failed to add zone." });
    }
});

// ================= TABLE MANAGEMENT APIS =================
const getTablesHandler = async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT * FROM tables WHERE restaurant_id = $1 ORDER BY id ASC", 
            [req.restaurantId]
        );
        res.json({ success: true, tables: result.rows, data: result.rows, maxTables: req.planLimits.maxTables });
    } catch (err) {
        console.error("❌ Fetch Tables Error:", err.message);
        res.status(500).json({ error: "Failed to fetch tables." });
    }
};

app.get('/api/tables', verifySubscription, getTablesHandler);
app.get('/api/tables/:restaurantId', verifySubscription, getTablesHandler);

app.post('/api/tables', verifySubscription, async (req, res) => {
    try {
        const restaurantId = req.restaurantId;
        const tableNo = req.body?.tableNo || req.body?.table_no || req.body?.number || req.body?.tableNumber || req.body?.name || req.body?.id;
        const zone = req.body?.zone || req.body?.zone_name || 'Main';

        if (!tableNo) {
            return res.status(400).json({ error: "Table number is required." });
        }

        const countRes = await pool.query("SELECT COUNT(*) FROM tables WHERE restaurant_id = $1", [restaurantId]);
        const currentCount = parseInt(countRes.rows[0].count);

        if (req.planLimits.maxTables !== -1 && currentCount >= req.planLimits.maxTables) {
            return res.status(403).json({ 
                error: `Your Basic Plan allows a maximum of ${req.planLimits.maxTables} tables. Please upgrade to Pro or Premium!` 
            });
        }

        const result = await pool.query(
            "INSERT INTO tables (restaurant_id, table_no, zone) VALUES ($1, $2, $3) RETURNING *",
            [restaurantId, String(tableNo), zone]
        );
        res.status(201).json({ success: true, table: result.rows[0], data: result.rows[0] });
    } catch (err) {
        console.error("Add table error:", err);
        res.status(500).json({ error: "Failed to add table." });
    }
});

app.delete('/api/tables/:id', verifySubscription, async (req, res) => {
    try {
        await pool.query(
            "DELETE FROM tables WHERE (id::text = $1 OR table_no = $1) AND restaurant_id = $2", 
            [req.params.id, req.restaurantId]
        );
        res.json({ success: true, message: "Table deleted successfully." });
    } catch (err) {
        res.status(500).json({ error: "Failed to delete table." });
    }
});

app.patch('/api/tables/:id/status', verifySubscription, async (req, res) => {
    try {
        const { status } = req.body;
        const tableIdOrNo = req.params.id;
        
        const result = await pool.query(
            "UPDATE tables SET status = $1 WHERE (id::text = $2 OR table_no = $2) AND restaurant_id = $3 RETURNING *",
            [status, tableIdOrNo, req.restaurantId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Table not found." });
        }

        res.json({ success: true, message: "Table status updated successfully.", table: result.rows[0] });
    } catch (err) {
        console.error("❌ Update Table Status Error:", err.message);
        res.status(500).json({ error: "Failed to update table status." });
    }
});

// ================= MISSING ADMIN DASHBOARD APIS (Express v5 Safe - No '?' in URL paths) =================
const getBrandingHandler = async (req, res) => {
    try {
        const result = await pool.query("SELECT * FROM restaurants WHERE id = $1", [req.restaurantId]);
        res.json({ success: true, branding: result.rows[0] || {}, data: result.rows[0] || {} });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch branding." });
    }
};

// 1. Branding GET route (Customer QR + Admin du-joner jonnoi open, POST-e security thakbe)
app.get(['/api/branding', '/api/public/branding'], getBrandingHandler);
app.get(['/api/branding/:restaurantId', '/api/public/branding/:restaurantId'], getBrandingHandler);

app.post('/api/branding', verifySubscription, async (req, res) => {
    res.json({ success: true, message: "Branding updated successfully." });
});

// 2. Menu GET route (Customer phone QR scan korle token charai menu load hobe)
const getMenuHandler = async (req, res) => {
    try {
        let restId = String(
            req.params.restaurantId ||
            req.query.restaurantId ||
            req.query.restId ||
            req.query.r ||
            req.headers['x-restaurant-id'] ||
            ''
        ).trim();

        if (!restId) {
            const allRests = await pool.query(`SELECT * FROM restaurants`);
            if (allRests.rows.length > 0) {
                const lastRest = allRests.rows[allRests.rows.length - 1];
                restId = String(lastRest.restaurant_id || lastRest.id || '').trim();
            }
        }

        if (!restId) {
            return res.status(400).json({ error: "Restaurant ID pawa jayni!" });
        }

        const result = await pool.query(
            "SELECT * FROM menu_items WHERE restaurant_id = $1 ORDER BY id ASC",
            [restId]
        );
        res.json({ success: true, restaurantId: restId, menu: result.rows, items: result.rows, data: result.rows });
    } catch (err) {
        console.error("Fetch menu error:", err.message);
        res.status(500).json({ error: "Failed to fetch menu." });
    }
};

app.get(['/api/menu', '/api/public/menu'], getMenuHandler);
app.get(['/api/menu/:restaurantId', '/api/public/menu/:restaurantId'], getMenuHandler);

app.post('/api/menu', verifySubscription, async (req, res) => {
    try {
        const { name, category, price, available, isAvailable } = req.body;
        const restaurantId = req.headers['x-restaurant-id'] || req.restaurantId;
        const cleanName = String(name || '').trim().replace(/\s+/g, ' ');

        if (!cleanName) {
            return res.status(400).json({ error: "Menu item name is required." });
        }

        // একই রেস্টুরেন্টে একই নামে (ছোট/বড় হাতের অক্ষর বা বাড়তি স্পেস বাদ দিয়ে) আইটেম আছে কিনা চেক
        const dupCheck = await pool.query(
            `SELECT id, name FROM menu_items
             WHERE restaurant_id = $1
               AND LOWER(REGEXP_REPLACE(BTRIM(name), '\\s+', ' ', 'g')) = LOWER($2)
             LIMIT 1`,
            [restaurantId, cleanName]
        );

        if (dupCheck.rows.length > 0) {
            return res.status(409).json({
                error: `"${dupCheck.rows[0].name}" নামে আইটেম আগে থেকেই মেনুতে আছে! অন্তত ১টি অক্ষর আলাদা বা বেশি দিয়ে নতুন নাম দিন।`
            });
        }

        const result = await pool.query(
            `INSERT INTO menu_items (restaurant_id, name, category, price, available)
             VALUES ($1, $2, $3, $4, $5) RETURNING *`,
            [restaurantId, cleanName, category || 'General', price || 0, available ?? isAvailable ?? true]
        );

        res.status(201).json({ success: true, item: result.rows[0], data: result.rows[0] });
    } catch (err) {
        console.error("❌ Add Menu Error:", err.message);
        res.status(500).json({ error: "Failed to add menu item." });
    }
});

app.patch('/api/menu/:id', verifySubscription, async (req, res) => {
    try {
        const { id } = req.params;
        const { name, category, price, available, isAvailable } = req.body;
        const restaurantId = req.headers['x-restaurant-id'] || req.restaurantId;
        const availVal = available !== undefined ? available : isAvailable;

        const fields = [];
        const values = [];
        let idx = 1;

        if (name !== undefined && String(name).trim() !== '') {
            const cleanName = String(name).trim().replace(/\s+/g, ' ');

            // এডিট করার সময় নিজের আইডি বাদে অন্য কোনো আইটেমের সাথে নাম মিলে যাচ্ছে কিনা চেক
            const dupCheck = await pool.query(
                `SELECT id, name FROM menu_items
                 WHERE restaurant_id = $1
                   AND id::text <> $2::text
                   AND LOWER(REGEXP_REPLACE(BTRIM(name), '\\s+', ' ', 'g')) = LOWER($3)
                 LIMIT 1`,
                [restaurantId, id, cleanName]
            );

            if (dupCheck.rows.length > 0) {
                return res.status(409).json({
                    error: `"${dupCheck.rows[0].name}" নামে আরেকটি আইটেম আগে থেকেই আছে! অন্তত ১টি অক্ষর আলাদা করুন।`
                });
            }

            fields.push(`name = $${idx++}`);
            values.push(cleanName);
        }
        if (category !== undefined && category !== '') {
            fields.push(`category = $${idx++}`);
            values.push(category);
        }
        if (price !== undefined && !Number.isNaN(Number(price))) {
            fields.push(`price = $${idx++}`);
            values.push(Number(price));
        }
        if (availVal !== undefined) {
            fields.push(`available = $${idx++}`);
            values.push(Boolean(availVal));
        }

        if (fields.length === 0) {
            return res.status(400).json({ error: "Nothing to update" });
        }

        values.push(id);
        const idParam = idx++;
        values.push(restaurantId);
        const restParam = idx++;

        const result = await pool.query(
            `UPDATE menu_items SET ${fields.join(', ')} WHERE id = $${idParam} AND restaurant_id = $${restParam} RETURNING *`,
            values
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Menu item not found" });
        }

        res.json({ success: true, item: result.rows[0], data: result.rows[0] });
    } catch (err) {
        console.error("Update Menu Error:", err.message);
        res.status(500).json({ error: err.message || "Failed to update menu item." });
    }
});

app.delete('/api/menu/:id', verifySubscription, async (req, res) => {
    try {
        const { id } = req.params;
        const restaurantId = req.headers['x-restaurant-id'] || req.restaurantId;

        const result = await pool.query(
            `DELETE FROM menu_items WHERE id = $1 AND restaurant_id = $2 RETURNING id`,
            [id, restaurantId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Menu item not found" });
        }

        res.json({ success: true, message: "Menu item deleted successfully." });
    } catch (err) {
        console.error("Delete Menu Error:", err.message);
        res.status(500).json({ error: "Failed to delete menu item." });
    }
});

app.get('/api/orders', verifySubscription, async (req, res) => {
    try {
        const status = req.query.status;
        let query = "SELECT * FROM orders WHERE restaurant_id = $1";
        if (status === 'active') query += " AND status != 'Completed'";
        query += " ORDER BY created_at DESC";
        const result = await pool.query(query, [req.restaurantId]);
        res.json({ success: true, orders: result.rows, data: result.rows });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch orders." });
    }
});
async function handleOrderStatusUpdate(req, res) {
    try {
        const { id } = req.params;
        const { status, payment } = req.body;
        const restId = req.restaurantId || req.headers['x-restaurant-id'] || req.body.restaurantId || req.body.restaurant_id;

        if (!status && !payment) {
            return res.status(400).json({ error: "Missing status or payment to update." });
        }

        const updates = [];
        const values = [];
        let idx = 1;

        if (status) {
            updates.push(`status = $${idx++}`);
            values.push(status);
        }
        if (payment) {
            updates.push(`payment = $${idx++}`);
            values.push(payment);
        }

        values.push(id);
        let query = `UPDATE orders SET ${updates.join(', ')} WHERE id = $${idx++}`;
        if (restId) {
            values.push(restId);
            query += ` AND restaurant_id = $${idx++}`;
        }
        query += ` RETURNING *`;

        const result = await pool.query(query, values);
        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Order not found." });
        }

        const updatedOrder = result.rows[0];
        const emitRestId = restId || updatedOrder.restaurant_id;

        if (emitRestId) {
            io.to(`resto_${emitRestId}`).emit('order_status_updated', updatedOrder);
            io.to(String(emitRestId)).emit('order_status_updated', updatedOrder);
        }

        res.json({ success: true, order: updatedOrder, data: updatedOrder });
    } catch (err) {
        console.error('Update order status error:', err);
        res.status(500).json({ error: "Failed to update order status." });
    }
}

app.patch('/api/orders/:id', verifySubscription, handleOrderStatusUpdate);
app.put('/api/orders/:id', verifySubscription, handleOrderStatusUpdate);
app.patch('/api/orders/:id/status', verifySubscription, handleOrderStatusUpdate);
app.put('/api/orders/:id/status', verifySubscription, handleOrderStatusUpdate);

app.get('/api/orders/void-logs', verifySubscription, async (req, res) => {
    res.json({ success: true, logs: [], voidLogs: [], data: [] });
});

function formatComboRow(row) {
    if (!row) return row;
    let parsedItems = row.items;
    if (typeof parsedItems === 'string') {
        try { parsedItems = JSON.parse(parsedItems); } catch { parsedItems = []; }
    }
    if (!Array.isArray(parsedItems)) parsedItems = [];

    const numPrice = Number(row.price || 0);
    const numMrp = row.original_price !== null && row.original_price !== undefined
        ? Number(row.original_price)
        : numPrice;

    return {
        ...row,
        title: row.name,
        name: row.name,
        price: numPrice,
        offer_price: numPrice,
        mrp: numMrp,
        original_price: numMrp,
        items: parsedItems,
        included_dishes: parsedItems,
        active: Boolean(row.available),
        available: Boolean(row.available)
    };
}

async function getCombosHandler(req, res) {
    try {
        const restaurantId = String(
            req.params.restaurantId ||
            req.headers['x-restaurant-id'] ||
            req.query.restaurantId ||
            req.restaurantId ||
            ''
        ).trim();

        if (!restaurantId) {
            return res.status(400).json({ error: "Restaurant ID পাওয়া যায়নি!" });
        }

        const result = await pool.query(
            `SELECT * FROM menu_combos
             WHERE restaurant_id = $1
             ORDER BY created_at DESC, id DESC`,
            [restaurantId]
        );

        const formatted = result.rows.map(formatComboRow);
        res.json({ success: true, combos: formatted, data: formatted });
    } catch (err) {
        console.error("❌ Fetch Combos Error:", err.message);
        res.status(500).json({ error: "কম্বো লিস্ট লোড করা যায়নি।" });
    }
}

// Public + Admin Combos API (Customer QR পেজে শুধু Active Combo দেখাবে)
app.get(['/api/combos', '/api/combos/:restaurantId', '/api/public/combos', '/api/public/combos/:restaurantId'], async (req, res) => {
    try {
        const restId = String(
            req.params.restaurantId ||
            req.headers['x-restaurant-id'] ||
            req.query.restaurantId ||
            req.query.restId ||
            req.query.r ||
            ''
        ).trim();

        if (!restId) {
            return res.status(400).json({ error: 'Restaurant ID পাওয়া যায়নি!' });
        }

        const isPublicReq = req.path.includes('/public/') || req.query.activeOnly === 'true';

        const result = await pool.query(
            `SELECT * FROM menu_combos
             WHERE restaurant_id = $1
             ORDER BY id DESC`,
            [restId]
        );

        let rows = result.rows.map(r => {
            if (typeof formatComboRow === 'function') return formatComboRow(r);
            let dishes = r.included_dishes || r.items || [];
            if (typeof dishes === 'string') {
                try { dishes = JSON.parse(dishes); } catch { dishes = []; }
            }
            const isActive = r.available !== false && r.active !== false;
            return {
                ...r,
                title: r.name || r.title,
                offer_price: Number(r.price ?? r.offer_price ?? 0),
                mrp: Number(r.original_price ?? r.mrp ?? r.price ?? 0),
                included_dishes: Array.isArray(dishes) ? dishes : [],
                active: isActive,
                available: isActive
            };
        });

        if (isPublicReq) {
            rows = rows.filter(c => c.active !== false && c.available !== false);
        }

        res.json({ success: true, combos: rows, data: rows });
    } catch (err) {
        console.error('❌ Fetch Combos Error:', err.message);
        res.status(500).json({ error: 'Combos load করা যায়নি।' });
    }
});

// Customer মোবাইলে Live Order Status চেক করার Public API
app.get('/api/public/orders', async (req, res) => {
    try {
        const restId = String(
            req.query.restaurantId ||
            req.query.restId ||
            req.query.r ||
            req.headers['x-restaurant-id'] ||
            ''
        ).trim();

        const rawTable = String(req.query.tableNo || req.query.table || '').trim();
        if (!restId) {
            return res.status(400).json({ error: 'Restaurant ID পাওয়া যায়নি!' });
        }

        const result = await pool.query(
            `SELECT * FROM orders
             WHERE restaurant_id = $1
               AND LOWER(COALESCE(payment, 'unpaid')) <> 'paid'
               AND LOWER(COALESCE(status, '')) NOT IN ('cancelled', 'canceled', 'rejected', 'paid', 'billed', 'completed', 'settled')
               AND created_at >= NOW() - INTERVAL '12 hours'
             ORDER BY created_at ASC`,
            [restId]
        );

        let orders = result.rows;
        if (rawTable) {
            const normTarget = rawTable.toLowerCase().replace(/^(table|t)[-\s]*/i, '').trim();
            orders = orders.filter(o => {
                const oNorm = String(o.table_no ?? '').toLowerCase().replace(/^(table|t)[-\s]*/i, '').trim();
                return oNorm === normTarget;
            });
        }

        res.json({ success: true, orders });
    } catch (err) {
        console.error('GET /api/public/orders error:', err.message);
        res.status(500).json({ error: 'Orders load করা যায়নি।' });
    }
});

app.post('/api/combos', verifySubscription, async (req, res) => {
    try {
        const restaurantId = String(
            req.headers['x-restaurant-id'] ||
            req.body.restaurantId ||
            req.restaurantId ||
            ''
        ).trim();

        const rawName = String(req.body.title || req.body.name || req.body.comboName || '').trim().replace(/\s+/g, ' ');
        const description = String(req.body.description || req.body.desc || '').trim();
        const price = Number(req.body.offer_price ?? req.body.price ?? req.body.comboPrice ?? req.body.combo_price ?? 0);
        const originalPriceRaw = req.body.mrp ?? req.body.original_price ?? req.body.originalPrice ?? price;
        const original_price = originalPriceRaw !== null && originalPriceRaw !== '' ? Number(originalPriceRaw) : price;
        const image_url = String(req.body.image_url || req.body.image || req.body.img || '').trim();
        const available = req.body.active ?? req.body.available ?? req.body.isAvailable ?? true;

        let items = req.body.included_dishes ?? req.body.items ?? req.body.includedItems ?? req.body.items_json ?? [];
        if (typeof items === 'string') {
            try { items = JSON.parse(items); } catch { items = items.split(',').map(s => s.trim()).filter(Boolean); }
        }
        if (!Array.isArray(items)) items = [];

        if (!restaurantId) {
            return res.status(400).json({ error: "Restaurant ID পাওয়া যায়নি!" });
        }
        if (!rawName) {
            return res.status(400).json({ error: "Combo-র নাম দেওয়া বাধ্যতামূলক!" });
        }
        if (Number.isNaN(price) || price <= 0) {
            return res.status(400).json({ error: "সঠিক Combo দাম দিন!" });
        }

        // একই নামে ডুপ্লিকেট কম্বো আটকানো
        const dupCheck = await pool.query(
            `SELECT id, name FROM menu_combos
             WHERE restaurant_id = $1
               AND LOWER(REGEXP_REPLACE(BTRIM(name), '\\s+', ' ', 'g')) = LOWER($2)
             LIMIT 1`,
            [restaurantId, rawName]
        );
        if (dupCheck.rows.length > 0) {
            return res.status(409).json({
                error: `"${dupCheck.rows[0].name}" নামে Combo আগে থেকেই আছে! অন্তত ১টি অক্ষর আলাদা করুন।`
            });
        }

        const result = await pool.query(
            `INSERT INTO menu_combos (restaurant_id, name, description, price, original_price, image_url, items, available)
             VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
             RETURNING *`,
            [restaurantId, rawName, description || null, price, original_price, image_url || null, JSON.stringify(items), Boolean(available)]
        );

        const formatted = formatComboRow(result.rows[0]);
        res.status(201).json({ success: true, combo: formatted, data: formatted });
    } catch (err) {
        console.error("❌ Add Combo Error:", err.message);
        res.status(500).json({ error: "Combo সেভ করা যায়নি: " + err.message });
    }
});
app.patch('/api/combos/:id', verifySubscription, async (req, res) => {
    try {
        const { id } = req.params;
        const restaurantId = String(req.headers['x-restaurant-id'] || req.restaurantId || '').trim();
        const availVal = req.body.available !== undefined ? req.body.available : req.body.isAvailable;

        const fields = [];
        const values = [];
        let idx = 1;

        if (req.body.name !== undefined && String(req.body.name).trim() !== '') {
            fields.push(`name = $${idx++}`);
            values.push(String(req.body.name).trim().replace(/\s+/g, ' '));
        }
        if (req.body.price !== undefined && !Number.isNaN(Number(req.body.price))) {
            fields.push(`price = $${idx++}`);
            values.push(Number(req.body.price));
        }
        if (availVal !== undefined) {
            fields.push(`available = $${idx++}`);
            values.push(Boolean(availVal));
        }

        if (fields.length === 0) {
            return res.status(400).json({ error: "Nothing to update" });
        }

        values.push(id);
        const idParam = idx++;
        values.push(restaurantId);
        const restParam = idx++;

        const result = await pool.query(
            `UPDATE menu_combos SET ${fields.join(', ')} WHERE id = $${idParam} AND restaurant_id = $${restParam} RETURNING *`,
            values
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Combo পাওয়া যায়নি!" });
        }
        res.json({ success: true, combo: result.rows[0], data: result.rows[0] });
    } catch (err) {
        console.error("❌ Update Combo Error:", err.message);
        res.status(500).json({ error: "Combo আপডেট করা যায়নি।" });
    }
});

async function updateComboHandler(req, res) {
    try {
        const { id } = req.params;
        const restaurantId = String(
            req.headers['x-restaurant-id'] ||
            req.body?.restaurantId ||
            req.query?.restaurantId ||
            req.restaurantId ||
            ''
        ).trim();

        if (!restaurantId) {
            return res.status(400).json({ error: "Restaurant ID pawa jayni!" });
        }

        // active / available / isAvailable / enabled — je naam-ei pathak na keno dhore nebe
        let availVal = undefined;
        if (req.body.active !== undefined) availVal = req.body.active;
        else if (req.body.available !== undefined) availVal = req.body.available;
        else if (req.body.isAvailable !== undefined) availVal = req.body.isAvailable;
        else if (req.body.is_active !== undefined) availVal = req.body.is_active;
        else if (req.body.enabled !== undefined) availVal = req.body.enabled;

        const fields = [];
        const values = [];
        let idx = 1;

        const incomingName = req.body.title ?? req.body.name;
        if (incomingName !== undefined && String(incomingName).trim() !== '') {
            fields.push(`name = $${idx++}`);
            values.push(String(incomingName).trim().replace(/\s+/g, ' '));
        }

        const incomingPrice = req.body.offer_price ?? req.body.price;
        if (incomingPrice !== undefined && !Number.isNaN(Number(incomingPrice))) {
            fields.push(`price = $${idx++}`);
            values.push(Number(incomingPrice));
        }

        const incomingMrp = req.body.mrp ?? req.body.original_price;
        if (incomingMrp !== undefined && !Number.isNaN(Number(incomingMrp))) {
            fields.push(`original_price = $${idx++}`);
            values.push(Number(incomingMrp));
        }

        if (req.body.description !== undefined) {
            fields.push(`description = $${idx++}`);
            values.push(String(req.body.description || '').trim() || null);
        }

        if (availVal !== undefined) {
            const boolVal = (availVal === true || availVal === 'true' || availVal === 1 || availVal === '1');
            fields.push(`available = $${idx++}`);
            values.push(boolVal);
        }

        let result;
        if (fields.length === 0) {
            // Jodi kono body chara direct toggle call ase, tahole automatic flip korbe (true <-> false)
            result = await pool.query(
                `UPDATE menu_combos
                 SET available = NOT COALESCE(available, TRUE)
                 WHERE id::text = $1::text AND restaurant_id = $2
                 RETURNING *`,
                [id, restaurantId]
            );
        } else {
            values.push(id);
            const idParam = idx++;
            values.push(restaurantId);
            const restParam = idx++;

            result = await pool.query(
                `UPDATE menu_combos
                 SET ${fields.join(', ')}
                 WHERE id::text = $${idParam}::text AND restaurant_id = $${restParam}
                 RETURNING *`,
                values
            );
        }

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Combo pawa jayni!" });
        }

        const formatted = formatComboRow(result.rows[0]);
        res.json({ success: true, combo: formatted, data: formatted });
    } catch (err) {
        console.error("❌ Update Combo Error:", err.message);
        res.status(500).json({ error: "Combo update kora jayni: " + err.message });
    }
}

app.patch('/api/combos/:id', verifySubscription, updateComboHandler);
app.put('/api/combos/:id', verifySubscription, updateComboHandler);
app.patch('/api/combos/:id/toggle', verifySubscription, updateComboHandler);
app.put('/api/combos/:id/toggle', verifySubscription, updateComboHandler);

app.delete('/api/combos/:id', verifySubscription, async (req, res) => {
    try {
        const { id } = req.params;
        const restaurantId = String(
            req.headers['x-restaurant-id'] ||
            req.query?.restaurantId ||
            req.restaurantId ||
            ''
        ).trim();

        const result = await pool.query(
            `DELETE FROM menu_combos WHERE id::text = $1::text AND restaurant_id = $2 RETURNING id`,
            [id, restaurantId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Combo pawa jayni!" });
        }
        res.json({ success: true, message: "Combo delete kora hoyeche!" });
    } catch (err) {
        console.error("❌ Delete Combo Error:", err.message);
        res.status(500).json({ error: "Combo delete kora jayni." });
    }
});

async function handleGetSalesHistory(req, res) {
    try {
        const requestedDays = parseInt(req.query.days) || 30;
        const maxPlanDays = req.planLimits?.dataMonths === -1 ? 3650 : (req.planLimits?.dataMonths || 1) * 30;
        const effectiveDays = Math.min(requestedDays, maxPlanDays);

        const result = await pool.query(
            `SELECT * FROM sales_invoices
             WHERE restaurant_id = $1 AND created_at >= NOW() - ($2 || ' days')::INTERVAL
             ORDER BY created_at DESC`,
            [req.restaurantId, effectiveDays]
        );

        // মেনু থেকে ক্যাটাগরি ও ছবির ম্যাপ তৈরি করা
        const menuLookup = {};
        try {
            const menuRes = await pool.query(
                `SELECT * FROM menu_items WHERE restaurant_id = $1`,
                [req.restaurantId]
            );
            menuRes.rows.forEach(m => {
                const key = String(m.name || '').trim().toLowerCase();
                if (key) {
                    menuLookup[key] = {
                        cat: m.category || 'General',
                        img: m.image_url || m.image || m.img || ''
                    };
                }
            });
        } catch {}

        // কোনো পুরনো বিলে items ফাঁকা থাকলে orders টেবিল থেকে মিলিয়ে নেওয়া
        let pastOrders = [];
        const needsBackfill = result.rows.some(r => {
            let arr = r.items;
            if (typeof arr === 'string') { try { arr = JSON.parse(arr); } catch { arr = []; } }
            return !Array.isArray(arr) || arr.length === 0;
        });

        if (needsBackfill) {
            try {
                const ordRes = await pool.query(
                    `SELECT * FROM orders
                     WHERE restaurant_id = $1 AND created_at >= NOW() - ($2 || ' days')::INTERVAL
                     ORDER BY created_at DESC`,
                    [req.restaurantId, effectiveDays]
                );
                pastOrders = ordRes.rows.filter(o => !['cancelled', 'canceled'].includes(String(o.status || '').toLowerCase()));
            } catch {}
        }

        const usedOrderIds = new Set();

        const normalizeItem = (it) => {
            const name = String(it?.name || it?.title || it?.item_name || 'Item').trim();
            const meta = menuLookup[name.toLowerCase()] || {};
            const qty = Number(it?.qty ?? it?.quantity ?? 1) || 1;
            const price = Number(it?.price ?? it?.rate ?? it?.unit_price ?? 0) || 0;
            const cat = it?.cat || it?.category || meta.cat || 'General';
            const img = it?.img || it?.image || it?.image_url || meta.img || '';
            return { name, title: name, qty, quantity: qty, price, cat, category: cat, img };
        };

        const enrichedRows = result.rows.map(row => {
            let items = row.items;
            if (typeof items === 'string') {
                try { items = JSON.parse(items); } catch { items = []; }
            }
            if (!Array.isArray(items)) items = [];

            if (items.length === 0 && pastOrders.length > 0) {
                const invTime = new Date(row.created_at).getTime();
                const invTable = String(row.table_no || '').trim().toLowerCase();

                const matched = pastOrders.filter(o => {
                    if (usedOrderIds.has(o.id)) return false;
                    const oTable = String(o.table_no || '').trim().toLowerCase();
                    if (invTable && oTable && invTable !== oTable) return false;
                    const oTime = new Date(o.created_at).getTime();
                    const diffHrs = Math.abs(invTime - oTime) / (1000 * 60 * 60);
                    return diffHrs <= 12;
                });

                const collected = [];
                matched.forEach(o => {
                    usedOrderIds.add(o.id);
                    let oItems = o.items ?? o.items_json ?? o.order_items ?? [];
                    if (typeof oItems === 'string') {
                        try { oItems = JSON.parse(oItems); } catch { oItems = []; }
                    }
                    if (Array.isArray(oItems)) collected.push(...oItems);
                });
                items = collected;
            }

            const cleanItems = items.map(normalizeItem);
            return {
                ...row,
                grand_total: Number(Number(row.grand_total || 0).toFixed(2)),
                items: cleanItems,
                items_json: cleanItems
            };
        });

        res.json(enrichedRows);
    } catch (err) {
        console.error('Sales history error:', err);
        res.status(500).json({ error: "Failed to fetch sales history." });
    }
}

app.get('/api/sales/history', verifySubscription, handleGetSalesHistory);
app.get('/api/sales', verifySubscription, handleGetSalesHistory);

app.get('/api/analytics/top-items', verifySubscription, async (req, res) => {
    try {
        const restId = String(
            req.headers['x-restaurant-id'] ||
            req.query.restaurantId ||
            req.restaurantId ||
            ''
        ).trim();

        if (!restId) {
            return res.status(400).json({ error: "Restaurant ID পাওয়া যায়নি!" });
        }

        const requestedDays = parseInt(req.query.days) || 30;
        const maxPlanDays = req.planLimits?.dataMonths === -1 ? 3650 : (req.planLimits?.dataMonths || 1) * 30;
        const effectiveDays = Math.min(requestedDays, maxPlanDays);
        const cutoffMs = Date.now() - effectiveDays * 24 * 60 * 60 * 1000;

        // ১. মেনু থেকে ক্যাটাগরি, ছবি ও দাম সংগ্রহ
        const menuLookup = {};
        try {
            const menuRes = await pool.query(
                `SELECT * FROM menu_items WHERE restaurant_id = $1`,
                [restId]
            );
            menuRes.rows.forEach(m => {
                const key = String(m.name || '').trim().toLowerCase();
                if (key) {
                    menuLookup[key] = {
                        cat: m.category || 'General',
                        img: m.image_url || m.image || m.img || '',
                        price: Number(m.price || 0)
                    };
                }
            });
        } catch (e) {
            console.warn('Top items menu lookup warning:', e.message);
        }

        const addEntry = (targetMap, rawName, rawQty, rawTotal, rawUnitPrice, rawCat, rawImg) => {
            const name = String(rawName || '').trim();
            if (!name) return;

            const meta = menuLookup[name.toLowerCase()] || {};
            const qty = Number(rawQty) || 1;
            const total = Number(rawTotal) > 0
                ? Number(rawTotal)
                : ((Number(rawUnitPrice) || meta.price || 0) * qty);

            if (!targetMap[name]) {
                targetMap[name] = {
                    name,
                    cat: rawCat || meta.cat || 'General',
                    img: rawImg || meta.img || '',
                    qty: 0,
                    revenue: 0
                };
            }
            targetMap[name].qty += qty;
            targetMap[name].revenue = Math.round((targetMap[name].revenue + total) * 100) / 100;
        };

        // ২. orders টেবিল থেকে হিসাব (প্রতিটা রো-তে item_name, qty, price থাকে)
        const ordersMap = {};
        let ordersQtySum = 0;
        try {
            const ordRes = await pool.query(
                `SELECT * FROM orders WHERE restaurant_id = $1`,
                [restId]
            );
            ordRes.rows.forEach(o => {
                const st = String(o.status || '').toLowerCase();
                if (['cancelled', 'canceled', 'rejected'].includes(st)) return;

                const dt = o.created_at || o.createdAt || o.order_time || o.timestamp;
                if (dt) {
                    const ms = new Date(dt).getTime();
                    if (!Number.isNaN(ms) && ms < cutoffMs) return;
                }

                if (o.item_name) {
                    const q = Number(o.qty || 1) || 1;
                    // orders.price আগেই unitPrice * qty হিসেবে সেভ করা আছে
                    addEntry(ordersMap, o.item_name, q, Number(o.price || 0), 0, o.category, o.image_url);
                    ordersQtySum += q;
                }
            });
        } catch (e) {
            console.warn('Top items orders query warning:', e.message);
        }

        // ৩. sales_invoices.items থেকে হিসাব (যদি orders টেবিল থেকে পুরনো রো ডিলিট হয়ে থাকে)
        const invoicesMap = {};
        let invoicesQtySum = 0;
        try {
            const invRes = await pool.query(
                `SELECT * FROM sales_invoices
                 WHERE restaurant_id = $1 AND created_at >= NOW() - ($2 || ' days')::INTERVAL`,
                [restId, effectiveDays]
            );
            invRes.rows.forEach(row => {
                let list = row.items;
                if (typeof list === 'string') {
                    try { list = JSON.parse(list); } catch { list = []; }
                }
                if (!Array.isArray(list)) return;

                list.forEach(it => {
                    if (!it || typeof it !== 'object') return;
                    const q = Number(it.qty ?? it.quantity ?? 1) || 1;
                    addEntry(
                        invoicesMap,
                        it.name || it.item_name || it.title,
                        q,
                        Number(it.total ?? it.subtotal ?? 0),
                        Number(it.price ?? it.rate ?? 0),
                        it.cat || it.category,
                        it.img || it.image || it.image_url
                    );
                    invoicesQtySum += q;
                });
            });
        } catch (e) {
            console.warn('Top items invoices query warning:', e.message);
        }

        const itemMap = ordersQtySum >= invoicesQtySum ? ordersMap : invoicesMap;
        const sorted = Object.values(itemMap).sort((a, b) => b.revenue - a.revenue || b.qty - a.qty);

        res.json({ success: true, itemMap, items: sorted });
    } catch (err) {
        console.error('❌ Top Items Error:', err.message);
        res.status(500).json({ error: 'Top items load করা যায়নি।' });
    }
});

// ================= STAFF / WAITER MANAGEMENT APIS (Enforces Pro Plan Max 2 Waiters) =================
app.get('/api/admin/staff/:restaurantId', verifySubscription, async (req, res) => {
    try {
        const { restaurantId } = req.params;
        const result = await pool.query("SELECT id, email, phone, role, created_at FROM restaurant_users WHERE restaurant_id = $1", [restaurantId]);
        res.json({ success: true, staff: result.rows, maxWaiters: req.planLimits.maxWaiters });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch staff." });
    }
});

app.post('/api/admin/staff', verifySubscription, async (req, res) => {
    try {
        const { restaurantId, email, phone, password, role } = req.body;
        if (!restaurantId || !email || !phone || !password) {
            return res.status(400).json({ error: "All staff fields are required." });
        }

        // যদি ওয়েটার অ্যাড করতে চায়, তবে প্রজেক্টের প্ল্যান অনুযায়ী ওয়েটার লিমিট চেক করব
        if (role === 'Waiter' && req.planLimits.maxWaiters !== -1) {
            const waiterCountRes = await pool.query("SELECT COUNT(*) FROM restaurant_users WHERE restaurant_id = $1 AND role = 'Waiter'", [restaurantId]);
            const currentWaiters = parseInt(waiterCountRes.rows[0].count);
            if (currentWaiters >= req.planLimits.maxWaiters) {
                return res.status(403).json({ 
                    error: `Your Pro Plan allows a maximum of ${req.planLimits.maxWaiters} waiters. Please upgrade to Premium for unlimited waiters!` 
                });
            }
        }

        const salt = await bcrypt.genSalt(10);
        const passwordHash = await bcrypt.hash(password, salt);

        const result = await pool.query(
            `INSERT INTO restaurant_users (restaurant_id, email, phone, password_hash, role) 
             VALUES ($1, $2, $3, $4, $5) RETURNING id, email, phone, role`,
            [restaurantId, email, phone, passwordHash, role || 'Waiter']
        );

        res.status(201).json({ success: true, staff: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: "Failed to add staff member." });
    }
});

// ================= KITCHEN MODULE APIS =================
app.get('/api/kitchen/orders/:restaurantId', verifySubscription, async (req, res) => {
    try {
        const { restaurantId } = req.params;
        const result = await pool.query(
            "SELECT * FROM orders WHERE restaurant_id = $1 AND status != 'Completed' ORDER BY created_at DESC",
            [restaurantId]
        );
        res.json({ success: true, orders: result.rows });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch kitchen orders." });
    }
});

app.patch('/api/kitchen/order-status', verifySubscription, async (req, res) => {
    try {
        const { orderId, status } = req.body;
        if (!orderId || !status) {
            return res.status(400).json({ error: "Order ID and status are required!" });
        }
        await pool.query("UPDATE orders SET status = $1 WHERE id = $2", [status, orderId]);
        res.json({ success: true, message: "Order status updated successfully." });
    } catch (err) {
        res.status(500).json({ error: "Failed to update order status." });
    }
});

// ================= ADMIN MODULE APIS (Enforces Data Retention: Basic=1 Month, Pro=6 Months) =================
app.get('/api/admin/menu/:restaurantId', verifySubscription, async (req, res) => {
    try {
        const { restaurantId } = req.params;
        const result = await pool.query("SELECT * FROM menu_items WHERE restaurant_id = $1 ORDER BY id DESC", [restaurantId]);
        res.json({ success: true, menu: result.rows });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch admin menu." });
    }
});

app.post('/api/admin/menu', verifySubscription, async (req, res) => {
    try {
        const { restaurantId, name, category, price, isAvailable } = req.body;
        if (!restaurantId || !name || !category || price === undefined) {
            return res.status(400).json({ error: "Required menu fields are missing!" });
        }
        const result = await pool.query(
            `INSERT INTO menu_items (restaurant_id, name, category, price, available) 
             VALUES ($1, $2, $3, $4, $5) RETURNING *`,
            [restaurantId, name, category, price, isAvailable ?? true]
        );
        res.status(201).json({ success: true, item: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: "Failed to add menu item." });
    }
});

app.put('/api/admin/menu/:itemId', async (req, res) => {
    try {
        const { itemId } = req.params;
        const { name, category, price, available } = req.body;
        const queryRes = await pool.query(
            `UPDATE menu_items SET name = COALESCE($1, name), category = COALESCE($2, category), 
             price = COALESCE($3, price), available = COALESCE($4, available) WHERE id = $5 RETURNING *`,
            [name, category, price, available, itemId]
        );
        res.json({ success: true, item: queryRes.rows[0] });
    } catch (err) {
        res.status(500).json({ error: "Failed to update menu item." });
    }
});

app.delete('/api/admin/menu/:itemId', async (req, res) => {
    try {
        const { itemId } = req.params;
        await pool.query("DELETE FROM menu_items WHERE id = $1", [itemId]);
        res.json({ success: true, message: "Menu item deleted successfully." });
    } catch (err) {
        res.status(500).json({ error: "Failed to delete menu item." });
    }
});

app.get('/api/admin/stats/:restaurantId', verifySubscription, async (req, res) => {
    try {
        const { restaurantId } = req.params;
        const months = req.planLimits.dataMonths;

        let dateFilter = "";
        let queryParams = [restaurantId];

        if (months !== -1) {
            dateFilter = "AND created_at >= NOW() - INTERVAL '1 month' * $2";
            queryParams.push(months);
        }

        const salesQuery = `SELECT COALESCE(SUM(grand_total), 0) as total_sales FROM sales_invoices WHERE restaurant_id = $1 ${dateFilter}`;
        const ordersQuery = `SELECT COUNT(*) as total_orders FROM orders WHERE restaurant_id = $1 ${dateFilter}`;

        const salesRes = await pool.query(salesQuery, queryParams);
        const ordersRes = await pool.query(ordersQuery, queryParams);

        res.json({
            success: true,
            totalSales: parseFloat(salesRes.rows[0].total_sales || 0),
            totalOrders: parseInt(ordersRes.rows[0].total_orders || 0),
            dataRetentionMonths: months
        });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch admin stats." });
    }
});

// ================= EXCEL DOWNLOAD RESTRICTION API =================
app.get('/api/admin/export-excel/:restaurantId', verifySubscription, async (req, res) => {
    if (!req.planLimits.excelAllowed) {
        return res.status(403).json({ 
            error: "Excel download is not available in the Basic Plan. Please upgrade to Pro or Premium to download Excel reports!" 
        });
    }
    try {
        // এক্সেল এক্সপোর্টের লজিক বা ডেমো রেসপন্স
        res.json({ success: true, message: "Excel report generated successfully for Pro/Premium plan." });
    } catch (err) {
        res.status(500).json({ error: "Excel export failed." });
    }
});

// ================= BILLING MODULE APIS =================
app.get('/api/billing/orders/:restaurantId', verifySubscription, async (req, res) => {
    try {
        const { restaurantId } = req.params;
        const result = await pool.query("SELECT * FROM orders WHERE restaurant_id = $1 AND payment = 'Unpaid' ORDER BY created_at DESC", [restaurantId]);
        res.json({ success: true, orders: result.rows });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch billing orders." });
    }
});

app.post('/api/billing/checkout', verifySubscription, async (req, res) => {
    try {
        const { orderId, tableNo, amount, paymentMethod } = req.body;
        const restId = req.restaurantId || req.headers['x-restaurant-id'];

        if ((!orderId && !tableNo) || !amount) {
            return res.status(400).json({ error: "Order ID/Table No and amount are required!" });
        }

        const invoiceNo = 'INV_' + Date.now();
        let targetTableNo = tableNo;
        let targetRestId = restId;

        if (orderId) {
            const orderRes = await pool.query("SELECT * FROM orders WHERE id = $1", [orderId]);
            if (orderRes.rows.length === 0) {
                return res.status(404).json({ error: "Order not found." });
            }
            const order = orderRes.rows[0];
            targetTableNo = order.table_no;
            targetRestId = order.restaurant_id;

            await pool.query("UPDATE orders SET payment = 'Paid', status = 'Completed' WHERE id = $1", [orderId]);
        } else {
            await pool.query(
                `UPDATE orders SET payment = 'Paid', status = 'Completed'
                 WHERE restaurant_id = $1 AND TRIM(table_no::text) = $2
                   AND LOWER(status) NOT IN ('completed', 'voided', 'cancelled')`,
                [targetRestId, String(targetTableNo).trim()]
            );
        }

        const cleanAmount = Math.round((Number(amount) || 0) * 100) / 100;

        let invoiceItems = req.body.items || req.body.orderItems || req.body.cart || req.body.dishes || [];
        if (typeof invoiceItems === 'string') {
            try { invoiceItems = JSON.parse(invoiceItems); } catch { invoiceItems = []; }
        }
        if (invoiceItems && !Array.isArray(invoiceItems) && typeof invoiceItems === 'object') {
            invoiceItems = Object.values(invoiceItems);
        }

        if (!Array.isArray(invoiceItems) || invoiceItems.length === 0) {
            try {
                const ordRes = await pool.query(
                    `SELECT * FROM orders WHERE restaurant_id = $1`,
                    [targetRestId]
                );

                const normTarget = String(targetTableNo || '').trim().toLowerCase();
                const nowMs = Date.now();
                const tableOrders = ordRes.rows.filter(o => {
                    const st = String(o.status || '').toLowerCase();
                    if (['cancelled', 'canceled', 'rejected'].includes(st)) return false;

                    const oTable = String(o.table_no ?? o.table_name ?? o.table_number ?? '').trim().toLowerCase();
                    if (normTarget && oTable && oTable !== normTarget) return false;

                    const dt = o.created_at || o.createdAt || o.order_time;
                    if (dt) {
                        const ms = new Date(dt).getTime();
                        if (!Number.isNaN(ms) && (nowMs - ms) > 24 * 60 * 60 * 1000) return false;
                    }
                    return true;
                });

                // আগে Unpaid অর্ডারগুলো নেবে; না থাকলে ওই টেবিলের রিসেন্ট অর্ডার নেবে
                const unpaidOnly = tableOrders.filter(o => String(o.payment || '').toLowerCase() !== 'paid');
                const sourceRows = unpaidOnly.length > 0 ? unpaidOnly : tableOrders;

                const collected = [];
                for (const o of sourceRows) {
                    if (o.item_name) {
                        const q = Number(o.qty || 1) || 1;
                        const lineTotal = Number(o.price || 0) || 0; // orders টেবিলে price = unitPrice * qty
                        collected.push({
                            name: String(o.item_name).trim(),
                            qty: q,
                            price: q > 0 ? Math.round((lineTotal / q) * 100) / 100 : lineTotal,
                            total: lineTotal
                        });
                    } else {
                        let oItems = o.items ?? o.items_json ?? o.order_items ?? [];
                        if (typeof oItems === 'string') {
                            try { oItems = JSON.parse(oItems); } catch { oItems = []; }
                        }
                        if (Array.isArray(oItems)) collected.push(...oItems);
                    }
                }
                invoiceItems = collected;
            } catch (itemErr) {
                console.warn('Invoice item auto-fetch skipped:', itemErr.message);
                invoiceItems = [];
            }
        }

        await pool.query(`
            ALTER TABLE sales_invoices
            ADD COLUMN IF NOT EXISTS customer_name VARCHAR(150) DEFAULT 'Guest',
            ADD COLUMN IF NOT EXISTS customer_phone VARCHAR(50) DEFAULT 'N/A';
        `).catch(() => {});

        let billCustomerName = String(req.body.customerName || req.body.customer_name || '').trim();
        let billCustomerPhone = String(req.body.customerPhone || req.body.customer_phone || '').trim();

        if (!billCustomerName || billCustomerName === 'Guest') {
            try {
                const cRes = await pool.query(
                    `SELECT customer_name, customer_phone FROM orders
                     WHERE restaurant_id = $1
                       AND LOWER(BTRIM(COALESCE(table_no::text, ''))) = LOWER(BTRIM($2::text))
                       AND COALESCE(NULLIF(BTRIM(customer_name), ''), 'Guest') <> 'Guest'
                     ORDER BY created_at DESC LIMIT 1`,
                    [targetRestId, targetTableNo]
                );
                if (cRes.rows.length > 0) {
                    billCustomerName = cRes.rows[0].customer_name;
                    if (!billCustomerPhone) billCustomerPhone = cRes.rows[0].customer_phone || 'N/A';
                }
            } catch {}
        }

        await pool.query(
            `INSERT INTO sales_invoices (restaurant_id, invoice_no, table_no, grand_total, payment_mode, items)
             VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
            [targetRestId, invoiceNo, targetTableNo, cleanAmount, paymentMethod || 'Cash', JSON.stringify(invoiceItems)]
        );

        // Oi table-er kono active Bill Req ba Service Call thakle seta resolved kore debe
        try {
            if (typeof ensureServiceCallsTable === 'function') {
                await ensureServiceCallsTable();
            }
            await pool.query(
                `UPDATE service_calls SET status = 'Resolved'
                 WHERE restaurant_id = $1 AND TRIM(table_no::text) = $2
                   AND LOWER(status) NOT IN ('resolved', 'completed', 'done')`,
                [targetRestId, String(targetTableNo).trim()]
            );
        } catch (callErr) {
            console.error('Checkout service_calls clear warning:', callErr);
        }

        // Waiter, Admin ar Billing screen-e table auto Free korbe
        io.to(`resto_${targetRestId}`).emit('order_status_updated', { tableNo: targetTableNo, paid: true });
        io.to(String(targetRestId)).emit('order_status_updated', { tableNo: targetTableNo, paid: true });
        io.to(`resto_${targetRestId}`).emit('service_call_updated', { tableNo: targetTableNo, paid: true });
        io.to(String(targetRestId)).emit('service_call_updated', { tableNo: targetTableNo, paid: true });

        res.json({ success: true, invoiceId: invoiceNo, message: "Payment processed successfully." });
    } catch (err) {
        console.error('Payment checkout error:', err);
        res.status(500).json({ error: "Payment checkout failed." });
    }
});

// ================= WAITER MODULE APIS =================
app.post('/api/waiter/orders', verifySubscription, async (req, res) => {
    try {
        const { restaurantId, tableNo, items } = req.body;
        if (!restaurantId || !tableNo || !items) {
            return res.status(400).json({ error: "Missing required waiter order data!" });
        }

        const insertedOrders = [];
        for (const item of items) {
            const result = await pool.query(
                `INSERT INTO orders (restaurant_id, table_no, item_name, qty, price, status, payment, customer_name, customer_phone)
                 VALUES ($1, $2, $3, $4, $5, 'Pending', 'Unpaid', 'Waiter Order', 'N/A') RETURNING *`,
                [restaurantId, tableNo, item.name, item.qty || 1, (item.price || 50) * (item.qty || 1)]
            );
            insertedOrders.push(result.rows[0]);
        }

        io.to(`resto_${restaurantId}`).emit('new_order_placed', { tableNo, orders: insertedOrders });
        res.status(201).json({ success: true, orderId: insertedOrders[0]?.id, orders: insertedOrders });
    } catch (err) {
        res.status(500).json({ error: "Waiter order creation failed." });
    }
});

// Service Calls টেবিল না থাকলে অটো তৈরি হবে
async function ensureServiceCallsTable() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS service_calls (
            id SERIAL PRIMARY KEY,
            restaurant_id VARCHAR(100) NOT NULL,
            table_no VARCHAR(50) NOT NULL,
            reason VARCHAR(255) DEFAULT 'Waiter Call',
            status VARCHAR(50) DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);
}

// 1. Active Service Calls লোড করা (Waiter পেজের জন্য)
// ৩০ মিনিটের বেশি বসে থাকা টেবিল চেক করে Waiter-এর Service Tab-এ অটো কল পাঠানো
async function checkOvertimeTablesAndAlert(specificRestId = null) {
    try {
        await ensureServiceCallsTable();

        const query = `
            SELECT restaurant_id,
                   table_no,
                   MIN(created_at) AS first_order_at,
                   BOOL_OR(LOWER(COALESCE(status, '')) IN ('bill requested', 'bill_requested', 'billing')) AS has_bill_req,
                   BOOL_OR(LOWER(COALESCE(status, '')) IN ('served', 'delivered')) AS has_served
            FROM orders
            WHERE LOWER(COALESCE(payment, 'unpaid')) <> 'paid'
              AND LOWER(COALESCE(status, '')) NOT IN ('cancelled', 'canceled', 'rejected', 'paid', 'billed', 'completed', 'settled')
              AND COALESCE(BTRIM(table_no::text), '') <> ''
              AND LOWER(BTRIM(table_no::text)) NOT IN ('counter', 'takeaway', 'parcel', 'delivery')
              AND created_at >= NOW() - INTERVAL '12 hours'
              AND ($1::text IS NULL OR restaurant_id = $1)
            GROUP BY restaurant_id, table_no
            HAVING MIN(created_at) <= NOW() - INTERVAL '30 minutes'
        `;

        const overdueRes = await pool.query(query, [specificRestId || null]);

        for (const row of overdueRes.rows) {
            // বিল রিকোয়েস্ট হয়ে গেলে বা খাবার এখনো সার্ভ না হলে অ্যালার্ট পাঠাবে না
            if (row.has_bill_req || !row.has_served) continue;

            const restId = String(row.restaurant_id);
            const tableNo = String(row.table_no);
            const firstOrderAt = row.first_order_at;

            // এই সেশনে (এই কাস্টমার বসার পর) আগেই ৩০ মিনিটের কল পাঠানো হয়েছে কিনা চেক
            const alreadySent = await pool.query(
                `SELECT id FROM service_calls
                 WHERE restaurant_id = $1
                   AND LOWER(BTRIM(table_no::text)) = LOWER(BTRIM($2::text))
                   AND reason ILIKE '%30 min%'
                   AND created_at >= $3
                 LIMIT 1`,
                [restId, tableNo, firstOrderAt]
            );

            if (alreadySent.rows.length > 0) continue;

            const reason = `⏰ Table ${tableNo} — 30 minit er opore bose ache!`;
            const inserted = await pool.query(
                `INSERT INTO service_calls (restaurant_id, table_no, reason, status)
                 VALUES ($1, $2, $3, 'Pending') RETURNING *`,
                [restId, tableNo, reason]
            );

            const call = inserted.rows[0];
            if (typeof io !== 'undefined' && call) {
                io.to(`resto_${restId}`).emit('new_service_call', call);
                io.to(restId).emit('new_service_call', call);
            }
        }
    } catch (err) {
        console.warn('Overtime 30-min table check skipped:', err.message);
    }
}

// প্রতি ১ মিনিট পরপর অটো ব্যাকগ্রাউন্ড চেক চলবে
if (!global._overtimeTableAlertTimer) {
    global._overtimeTableAlertTimer = setInterval(() => {
        checkOvertimeTablesAndAlert();
    }, 60 * 1000);
}

// 1. Active Service Calls লোড করা (Waiter পেজের জন্য)
app.get('/api/calls', async (req, res) => {
    try {
        await ensureServiceCallsTable();
        const restId = req.headers['x-restaurant-id'] || req.query.restaurantId || req.query.restaurant_id;
        if (!restId) return res.status(400).json({ error: 'Missing restaurantId' });

        // Waiter পেজ লোড/রিফ্রেশ করলেই ৩০+ মিনিটের টেবিল চেক করে নেবে
        await checkOvertimeTablesAndAlert(String(restId));

        const result = await pool.query(
            `SELECT * FROM service_calls
             WHERE restaurant_id = $1 AND LOWER(status) NOT IN ('resolved', 'completed', 'done')
             ORDER BY created_at DESC`,
            [restId]
        );
        res.json({ success: true, calls: result.rows });
    } catch (err) {
        console.error('GET /api/calls error:', err);
        res.status(500).json({ error: 'Failed to load service calls' });
    }
});

// 2. নতুন Service Call তৈরি করা (Customer পেজের জন্য)
app.post('/api/calls', async (req, res) => {
    try {
        await ensureServiceCallsTable();
        const restId = req.headers['x-restaurant-id'] || req.body.restaurantId || req.body.restaurant_id;
        const tableNo = String(req.body.tableNo ?? req.body.table_no ?? req.body.table ?? '1');
        const reason = req.body.reason || req.body.type || req.body.message || 'Waiter Call';

        if (!restId) return res.status(400).json({ error: 'Missing restaurantId' });

        const result = await pool.query(
            `INSERT INTO service_calls (restaurant_id, table_no, reason, status)
             VALUES ($1, $2, $3, 'Pending') RETURNING *`,
            [restId, tableNo, reason]
        );
        const call = result.rows[0];

        io.to(`resto_${restId}`).emit('new_service_call', call);
        io.to(restId).emit('new_service_call', call);

        res.status(201).json({ success: true, call });
    } catch (err) {
        console.error('POST /api/calls error:', err);
        res.status(500).json({ error: 'Failed to create service call' });
    }
});

// 3. Service Call Attend / Resolve করা (Waiter পেজের জন্য)
app.patch('/api/calls/:id', async (req, res) => {
    try {
        await ensureServiceCallsTable();
        const { id } = req.params;
        const restId = req.headers['x-restaurant-id'] || req.body.restaurantId || req.body.restaurant_id;
        const status = req.body.status || 'Resolved';

        const result = await pool.query(
            `UPDATE service_calls SET status = $1 WHERE id = $2 RETURNING *`,
            [status, id]
        );
        const updated = result.rows[0];
        const emitRestId = restId || updated?.restaurant_id;

        if (emitRestId) {
            io.to(`resto_${emitRestId}`).emit('service_call_updated', updated || { id, status });
            io.to(emitRestId).emit('service_call_updated', updated || { id, status });
        }

        res.json({ success: true, call: updated });
    } catch (err) {
        console.error('PATCH /api/calls/:id error:', err);
        res.status(500).json({ error: 'Failed to update service call' });
    }
});

// Admin Dashboard: Force Reset / Clear Table (Unpaid orders + Pending service calls clear)
async function handleClearTable(req, res) {
    try {
        const rawTable = String(req.params.tableNo || req.body?.tableNo || '').trim();
        const restId = String(
            req.headers['x-restaurant-id'] ||
            req.query?.restaurantId ||
            req.body?.restaurantId ||
            req.restaurantId ||
            ''
        ).trim();

        if (!restId || !rawTable) {
            return res.status(400).json({ error: 'Restaurant ID বা Table No পাওয়া যায়নি!' });
        }

        const normTable = rawTable.toLowerCase().replace(/^(table|t)[-\s]*/i, '').trim();

        // ১. ওই টেবিলের সব Unpaid / অ্যাকটিভ অর্ডার ডিলিট করা (Paid অর্ডার রেখে দেওয়া যাতে Analytics নষ্ট না হয়)
        const delOrders = await pool.query(
            `DELETE FROM orders
             WHERE restaurant_id = $1
               AND (
                   LOWER(BTRIM(COALESCE(table_no::text, ''))) = LOWER(BTRIM($2::text))
                   OR REGEXP_REPLACE(LOWER(BTRIM(COALESCE(table_no::text, ''))), '^(table|t)[-\\s]*', '') = $3
               )
               AND LOWER(COALESCE(payment, 'unpaid')) <> 'paid'
               AND LOWER(COALESCE(status, '')) NOT IN ('paid', 'completed', 'billed', 'settled')
             RETURNING id`,
            [restId, rawTable, normTable]
        );

        // ২. ওই টেবিলে Paid কোনো অর্ডার যদি এখনো Served/Bill Requested স্ট্যাটাসে আটকে থাকে, সেটাকে Completed করে দেওয়া
        await pool.query(
            `UPDATE orders
             SET status = 'Completed'
             WHERE restaurant_id = $1
               AND (
                   LOWER(BTRIM(COALESCE(table_no::text, ''))) = LOWER(BTRIM($2::text))
                   OR REGEXP_REPLACE(LOWER(BTRIM(COALESCE(table_no::text, ''))), '^(table|t)[-\\s]*', '') = $3
               )
               AND LOWER(COALESCE(payment, '')) = 'paid'
               AND LOWER(COALESCE(status, '')) NOT IN ('completed', 'paid', 'billed', 'settled', 'cancelled', 'canceled')`,
            [restId, rawTable, normTable]
        );

        // ৩. ওই টেবিলের সব Pending Service Call (৩০ মিনিটের অটো কল সহ) Resolve করে দেওয়া
        try {
            await ensureServiceCallsTable();
            await pool.query(
                `UPDATE service_calls
                 SET status = 'Resolved'
                 WHERE restaurant_id = $1
                   AND (
                       LOWER(BTRIM(COALESCE(table_no::text, ''))) = LOWER(BTRIM($2::text))
                       OR REGEXP_REPLACE(LOWER(BTRIM(COALESCE(table_no::text, ''))), '^(table|t)[-\\s]*', '') = $3
                   )
                   AND LOWER(COALESCE(status, 'pending')) NOT IN ('resolved', 'completed', 'done')`,
                [restId, rawTable, normTable]
            );
        } catch (callErr) {
            console.warn('Clear table service_calls skipped:', callErr.message);
        }

        // ৪. Kitchen, Waiter, Admin ও Customer স্ক্রিনে লাইভ আপডেট পাঠানো
        if (typeof io !== 'undefined') {
            const payload = { tableNo: rawTable, restaurantId: restId, cleared: true };
            io.to(`resto_${restId}`).emit('table_cleared', payload);
            io.to(`resto_${restId}`).emit('order_status_updated', payload);
            io.to(`resto_${restId}`).emit('service_call_updated', payload);
            io.to(restId).emit('table_cleared', payload);
        }

        res.json({
            success: true,
            clearedOrders: delOrders.rowCount,
            message: `Table ${rawTable} সম্পূর্ণ রিসেট করা হয়েছে!`
        });
    } catch (err) {
        console.error('❌ Clear Table Error:', err.message);
        res.status(500).json({ error: 'Table reset করা যায়নি: ' + err.message });
    }
}

app.delete('/api/orders/table/:tableNo/clear', handleClearTable);
app.post('/api/tables/:tableNo/reset', handleClearTable);

// GET /api/pins - রেস্তোরাঁর কিচেন, ওয়েটার ও বিলিং পিন আনা
app.get('/api/pins', async (req, res) => {
    try {
        const restId = (
            req.headers['x-restaurant-id'] ||
            req.query.restaurantId ||
            req.query.restaurant_id ||
            ''
        ).toString().trim();

        if (!restId) {
            return res.status(400).json({ error: 'Restaurant ID is required' });
        }

        const result = await pool.query(
            `SELECT kitchen_pin, waiter_pin, billing_pin
             FROM restaurants
             WHERE id = $1`,
            [restId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Restaurant not found' });
        }

        const row = result.rows[0];
        return res.json({
            kitchen_pin: row.kitchen_pin || '888888',
            waiter_pin: row.waiter_pin || '888888',
            billing_pin: row.billing_pin || '888888'
        });
    } catch (err) {
        console.error('GET /api/pins error:', err);
        return res.status(500).json({ error: 'Failed to load staff PINs' });
    }
});

// POST /api/pins - ৬ সংখ্যার কিচেন, ওয়েটার ও বিলিং পিন ডাটাবেসে সেভ করা
app.post('/api/pins', async (req, res) => {
    try {
        const restId = (
            req.headers['x-restaurant-id'] ||
            req.body.restaurantId ||
            req.body.restaurant_id ||
            ''
        ).toString().trim();

        const kitchenPin = String(req.body.kitchen_pin || '').trim();
        const waiterPin = String(req.body.waiter_pin || '').trim();
        const billingPin = String(req.body.billing_pin || '').trim();

        if (!restId) {
            return res.status(400).json({ error: 'Restaurant ID is required' });
        }

        const sixDigitRegex = /^\d{6}$/;
        if (
            !sixDigitRegex.test(kitchenPin) ||
            !sixDigitRegex.test(waiterPin) ||
            !sixDigitRegex.test(billingPin)
        ) {
            return res.status(400).json({
                error: 'Kitchen, Waiter, and Billing PINs must each be exactly 6 digits'
            });
        }

        const updated = await pool.query(
            `UPDATE restaurants
             SET kitchen_pin = $1,
                 waiter_pin = $2,
                 billing_pin = $3
             WHERE id = $4
             RETURNING id, kitchen_pin, waiter_pin, billing_pin`,
            [kitchenPin, waiterPin, billingPin, restId]
        );

        if (updated.rows.length === 0) {
            return res.status(404).json({ error: 'Restaurant not found' });
        }

        return res.json({
            success: true,
            kitchen_pin: updated.rows[0].kitchen_pin,
            waiter_pin: updated.rows[0].waiter_pin,
            billing_pin: updated.rows[0].billing_pin
        });
    } catch (err) {
        console.error('POST /api/pins error:', err);
        return res.status(500).json({ error: 'Failed to save staff PINs' });
    }
});

// ================= SOCKET.IO REALTIME ROOMS =================
io.on('connection', (socket) => {
    socket.on('join_restaurant', (data) => {
        const restId = typeof data === 'string' ? data : (data?.restaurantId || data?.restaurant_id);
        if (!restId) return;
        socket.join(`resto_${restId}`);
        socket.join(String(restId));
    });
});
if (process.env.REDIS_URL || process.env.USE_REDIS === 'true') {
    try {
        const { createClient } = require('redis');
        const { createAdapter } = require('@socket.io/redis-adapter');
        const pubClient = createClient({ url: process.env.REDIS_URL || 'redis://localhost:6379' });
        const subClient = pubClient.duplicate();

        Promise.all([pubClient.connect(), subClient.connect()]).then(() => {
            io.adapter(createAdapter(pubClient, subClient));
            console.log("⚡ Socket.io Redis Adapter Connected Successfully!");
        }).catch(err => {
            console.warn("⚠️ Redis Adapter Connection Failed:", err.message);
        });
    } catch (rErr) {
        console.warn("⚠️ Redis module/setup warning:", rErr.message);
    }
}

// ================= PRODUCTION ERROR MASKING MIDDLEWARE =================
app.use((err, req, res, next) => {
    console.error("🔒 Security Error Log:", err.message);
    res.status(500).json({ error: "Internal Security Error. Request blocked." });
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
    console.log(`🚀 OrderTrack High-Scale Enterprise Server running on port ${PORT}`);
});