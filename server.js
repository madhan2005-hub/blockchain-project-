//import modules 
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const session = require("express-session");
const app = express();
const crypto = require("crypto");
const sharp = require("sharp");
const Tesseract = require("tesseract.js");



function applyValidationRules(fields, grades) {

    let errors = [];

    const allowedGrades = ["o","a+","a","b+","b","c+","c","pass","fail"];

    // Grade rule
    for (let subject in grades) {
        if (!allowedGrades.includes(grades[subject].toLowerCase())) {
            errors.push(subject.toUpperCase() + " has invalid grade format");
        }
    }

    // Date rule
    if (fields.date) {
        const datePattern = /^\d{2}[\/\.\-]\d{2}[\/\.\-]\d{4}$/;
        if (!datePattern.test(fields.date)) {
            errors.push("Invalid date format");
        }
    }

    // Identity rule
    if (!fields.primaryId && !fields.registration && !(fields.name && fields.date)) {
        errors.push("Insufficient identity information");
    }

    return errors;
}




function extractAcademicGrades(text) {

    text = text.toLowerCase();

    let gradeMap = {};

    // More flexible pattern
    const gradeRegex = /\b([a-z]{2,4}\d{2,4})\s*[:\-]?\s*(o|a\+|a|b\+|b|c\+|c|pass|fail)\b/g;

    let match;

    while ((match = gradeRegex.exec(text)) !== null) {
        const subject = match[1].trim();
        const grade = match[2].trim();
        gradeMap[subject] = grade;
    }

    return gradeMap;
}

function renderResult(title, message, type = "info") {

    let color = "#1f3c88";
    let icon = "ℹ";

    if (type === "success") {
        color = "#2e7d32";
        icon = "✔";
    }

    if (type === "error") {
        color = "#c62828";
        icon = "⚠";
    }

    return `
    <html>
    <head>
    <style>
        body {
            margin:0;
            height:100vh;
            display:flex;
            justify-content:center;
            align-items:center;
            background: linear-gradient(135deg,#1f3c88,#162d66);
            font-family:Segoe UI, Arial;
        }

        .card {
            background:white;
            padding:40px;
            width:420px;
            border-radius:12px;
            text-align:center;
            box-shadow:0 15px 40px rgba(0,0,0,0.3);
            animation: popIn 0.5s ease forwards;
        }

        .icon {
            font-size:60px;
            margin-bottom:15px;
            color:${color};
        }

        h2 {
            margin:10px 0;
            color:${color};
        }

        p {
            color:#555;
            font-size:16px;
        }

        @keyframes popIn {
            from { transform:scale(0.8); opacity:0; }
            to { transform:scale(1); opacity:1; }
        }
    </style>
    </head>
    <body>
        <div class="card">
            <div class="icon">${icon}</div>
            <h2>${title}</h2>
            <p>${message}</p>
        </div>
    </body>
    </html>
    `;
}




function extractImportantFields(text) {

    text = text.toLowerCase();

    let fields = {};

    // Name (first two-word pattern)
    const nameMatch = text.match(/\b[a-z]{3,}\s[a-z]{3,}\b/);
    if (nameMatch) fields.name = nameMatch[0];

    // Strong ID (12 digit)
    const idMatch = text.match(/\b\d{12}\b/);
    if (idMatch) fields.primaryId = idMatch[0];

    // Registration-like alphanumeric
    const regMatch = text.match(/\b[a-z]+\d{4,}\b/);
    if (regMatch) fields.registration = regMatch[0];

    // Dates
    const dateMatch = text.match(/\d{2}[\/\.\-]\d{2}[\/\.\-]\d{4}/);
    if (dateMatch) fields.date = dateMatch[0];

    return fields;
}
function hashValue(value) {
    return crypto.createHash("sha256").update(value).digest("hex");
}



function extractUniversalFields(text) {

    const data = {};

    // Normalize text
    text = text.toLowerCase();

    // ================= DATE EXTRACTION =================
    const dateRegex = /\d{2}[\/\.\-]\d{2}[\/\.\-]\d{4}/g;
    const dates = text.match(dateRegex);
    if (dates) {
        data.dates = dates;
    }

    // ================= PHONE EXTRACTION =================
    const phoneRegex = /(\+91[\-\s]?)?[6-9]\d{9}/g;
    const phones = text.match(phoneRegex);
    if (phones) {
        data.phones = phones;
    }

    // ================= YEAR RANGE =================
    const yearRangeRegex = /(20\d{2})\s*[-–]\s*(20\d{2})/g;
    const yearRanges = text.match(yearRangeRegex);
    if (yearRanges) {
        data.yearRanges = yearRanges;
    }

    return data;
}



function extractByKeywords(text, keywords, valuePattern) {

    for (let word of keywords) {

        const regex = new RegExp(
            word + "\\s*[:\\.\\-]?\\s*(" + valuePattern + ")",
            "i"
        );

        const match = text.match(regex);

        if (match) {
            return match[1].trim();
        }
    }

    return null;
}


function generateIdentityFingerprint(text) {

    text = text.toLowerCase();

    let identityCore = null;

    // 1️⃣ Aadhaar (12 digit strong ID)
    const aadhaar = text.match(/\b\d{12}\b/);
    if (aadhaar) {
        identityCore = aadhaar[0];
    }

    // 2️⃣ PAN (5 letters + 4 digits + 1 letter)
    if (!identityCore) {
        const pan = text.match(/\b[a-z]{5}\d{4}[a-z]\b/i);
        if (pan) identityCore = pan[0];
    }

    // 3️⃣ Registration / Roll / Admission ID (must contain letters + numbers)
    if (!identityCore) {
        const reg = text.match(/\b[a-z]+\d{4,}\b/);
        if (reg) identityCore = reg[0];
    }

    // 4️⃣ Patient ID (numbers with prefix like MAS67891)
    if (!identityCore) {
        const patientId = text.match(/\b[a-z]{2,5}\d{3,}\b/);
        if (patientId) identityCore = patientId[0];
    }

    // 5️⃣ Last fallback → Name + DOB ONLY
    if (!identityCore) {
        const name = text.match(/\b[a-z]{3,}\s[a-z]{3,}\b/);
        const dob = text.match(/\d{2}[\/\.\-]\d{2}[\/\.\-]\d{4}/);

        if (name && dob) {
            identityCore = name[0] + "|" + dob[0];
        }
    }

    if (!identityCore) return null;

    console.log("Identity Core Used:", identityCore);

    return crypto
        .createHash("sha256")
        .update(identityCore)
        .digest("hex");
}

/* ================= MIDDLEWARE*/
app.use(express.urlencoded({ extended: true }));
app.use(express.json());


app.use(session({
    secret: "certificate-secret",
    resave: false,
    saveUninitialized: true
}));


/* ================= MONGODB ================= */
mongoose.connect("mongodb://127.0.0.1:27017/certificatePlatform")
.then(() => console.log("MongoDB Connected"))
.catch(err => console.log("MongoDB Error:", err.message));


/* ================= USER SCHEMA ================= */
const userSchema = new mongoose.Schema({
    email: String,
    password: String,
    role: String,
    approved: { type: Boolean, default: false }
});
const User = mongoose.model("User", userSchema);
const certificateSchema = new mongoose.Schema({
    fileName: { type: String, required: true },
    filePath: { type: String, required: true },
    uploadedBy: { type: String, required: true },

    fileHash: { type: String, required: true, unique: true },
    identityHash: { type: String, required: true },

    originalValues: { type: Object, required: true },   // 🔥 STORE ACTUAL VALUES
    fieldHashes: { type: Object, required: true },

    uploadDate: { type: Date, default: Date.now }
});

const Certificate = mongoose.model("Certificate", certificateSchema);


/* ================= AUTH MIDDLEWARE ================= */
function isLoggedIn(req, res, next) {
    if (!req.session.userEmail) return res.redirect("/login");
    next();
}


/* ================= UPLOAD SETUP ================= */
const uploadDir = path.join(__dirname, "uploads");
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });


const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) =>
        cb(null, Date.now() + "-" + file.originalname.replace(/\s+/g, "_"))
});
const upload = multer({ storage });


/* ================= COMMON STYLE ================= */
const baseStyle = `
<style>
* { box-sizing: border-box; }
body { margin:0; font-family:Segoe UI, Arial; background:#f4f6f9; }
header {
  background:#1f3c88; color:white; padding:18px;
  text-align:center; font-size:24px; font-weight:600;
}
.card,.dashboard {
  background:white; width:420px; max-width:90%;
  margin:90px auto; padding:35px;
  border-radius:10px;
  box-shadow:0 8px 20px rgba(0,0,0,0.15);
}
input,select {
  width:100%; padding:14px; margin:12px 0;
  border-radius:6px; border:1px solid #ccc;
  font-size:16px;
}
button {
  width:100%; padding:14px; margin-top:15px;
  background:#1f3c88; color:white;
  border:none; border-radius:6px;
  font-size:17px; cursor:pointer;
}
button:hover { background:#162d66; }
.btn-danger { background:#e53935; }
.btn-secondary { background:#ccc; color:#333; }
a {
  display:block; margin-top:18px;
  text-align:center; text-decoration:none;
  color:#1f3c88; font-weight:500;
}
.actions { display:flex; gap:15px; justify-content:center; }
</style>
`;


/* ================= ROOT ================= */
app.get("/", (req, res) => res.redirect("/login"));


/* ================= LOGIN ================= */
app.get("/login", (req, res) => {
    res.send(`
    <html><head>${baseStyle}</head><body>
    <header>BLOCKCHAIN-ASSISTED CLOUD FRAMEWORK FOR SECURE DIGITAL RECORD VERIFICATION WITH AI SUPPORT</header>
    <div class="card">
        <h2 style="text-align:center;">Login</h2>
        <form method="POST" action="/login">
            <input name="email" placeholder="Email" required />
            <input type="password" name="password" placeholder="Password" required />
            <button>Login</button>
        </form>
        <a href="/register">New user? Register</a>
    </div>
    </body></html>
    `);
});


app.post("/login", async (req, res) => {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.send("User not found");


    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.send("Invalid password");


    // BLOCK user/verifier if not approved
// 🚫 BLOCK ONLY USER IF NOT APPROVED
if (user.role === "User" && !user.approved) {
    return res.send(`
    <html>
    <head>${baseStyle}</head>
    <body>
        <header>BLOCKCHAIN-ASSISTED CLOUD FRAMEWORK FOR SECURE DIGITAL RECORD VERIFICATION WITH AI SUPPORT</header>
        <div class="card">
            <h3>Account Pending Approval</h3>
            <p>Your account is waiting for admin approval.</p>
        </div>
    </body>
    </html>
    `);
}



    req.session.userEmail = user.email;
    req.session.role = user.role;


    if (user.role === "Admin") return res.redirect("/admin");
    if (user.role === "Verifier") return res.redirect("/verifier");
    res.redirect("/user");
});


/* ================= REGISTER ================= */
app.get("/register", (req, res) => {
    res.send(`
    <html><head>${baseStyle}</head><body>
    <header>BLOCKCHAIN-ASSISTED CLOUD FRAMEWORK FOR SECURE DIGITAL RECORD VERIFICATION WITH AI SUPPORT</header>
    <div class="card">
        <h2 style="text-align:center;">Register</h2>
        <form method="POST" action="/register">
            <input name="email" placeholder="Email" required />
            <input type="password" name="password" placeholder="Password" required />
            <select name="role">
                <option>User</option>
                <option>Verifier</option>
            </select>
            <button>Register</button>
        </form>
        <a href="/login">Already registered? Login</a>
    </div>
    </body></html>
    `);
});


app.post("/register", async (req, res) => {
    const { email, password, role } = req.body;

    if (await User.findOne({ email })) {
        return res.send("Already registered");
    }

    const hashed = await bcrypt.hash(password, 10);

    await User.create({
        email,
        password: hashed,
        role,
        approved: role === "User" ? false : true
    });

    // ✅ ROLE-BASED MESSAGE
    // ✅ ROLE-BASED MESSAGE
if (role === "User") {
    res.send(`
    <html>
    <head>
    ${baseStyle}
    <style>
    .info {
        text-align: center;
        animation: popIn 0.6s ease;
    }
    .info-icon {
        font-size: 60px;
        color: #f9a825;
    }
    .info h2 {
        color: #f9a825;
        margin-top: 15px;
    }
    @keyframes popIn {
        from { transform: scale(0.8); opacity: 0; }
        to { transform: scale(1); opacity: 1; }
    }
    </style>
    </head>

    <body>
    <header>BLOCKCHAIN-ASSISTED CLOUD FRAMEWORK FOR SECURE DIGITAL RECORD VERIFICATION WITH AI SUPPORT</header>

    <div class="card info">
        <div class="info-icon">⏳</div>
        <h2>Registration Successful</h2>
        <p>Your account has been created.</p>
        <p style="color:#555;">Please wait for admin approval before login.</p>
    </div>

    </body>
    </html>
    `);
} else {
    res.send(`
    <html>
    <head>
    ${baseStyle}
    <style>
    .success {
        text-align: center;
        animation: popIn 0.6s ease;
    }
    .success-icon {
        font-size: 60px;
        color: #2e7d32;
    }
    .success h2 {
        color: #2e7d32;
        margin-top: 15px;
    }
    @keyframes popIn {
        from { transform: scale(0.8); opacity: 0; }
        to { transform: scale(1); opacity: 1; }
    }
    </style>
    </head>

    <body>
    <header>BLOCKCHAIN-ASSISTED CLOUD FRAMEWORK FOR SECURE DIGITAL RECORD VERIFICATION WITH AI SUPPORT</header>

    <div class="card success">
        <div class="success-icon">✔</div>
        <h2>Registration Successful</h2>
        <p>Your account has been created successfully.</p>
        <p style="color:#555;">You can now login using your credentials.</p>

        <a href="/login" class="btn-primary" style="margin-top:20px; display:inline-block;">
            Go to Login
        </a>
    </div>

    </body>
    </html>
    `);
}
})


    
/* ================= USER DASHBOARD ================= */
app.get("/user", isLoggedIn, (req, res) => {
    res.send(`
    <html><head>${baseStyle}</head><body>
    <header>User Dashboard</header>
    <div class="dashboard">
        <div class="actions">
            <a href="/upload">Upload Certificate</a>
            <a href="/logout" class="btn-secondary">Logout</a>
        </div>
    </div>
    </body></html>
    `);
});


/* ================= VERIFIER DASHBOARD ================= */
/* ================= VERIFIER DASHBOARD ================= */
app.get("/verifier", isLoggedIn, (req, res) => {

    if (req.session.role !== "Verifier") {
        return res.send("Access Denied");
    }

    res.send(`
    <html><head>${baseStyle}</head><body>
    <header>Verifier Dashboard</header>
    <div class="dashboard">
        <div class="actions">
            <a href="/verify">Verify Certificate</a>
            <a href="/logout" class="btn-secondary">Logout</a>
        </div>
    </div>
    </body></html>
    `);
});
/* ================= VERIFY PAGE ================= */
app.get("/verify", isLoggedIn, (req, res) => {

    if (req.session.role !== "Verifier") {
        return res.send("Access Denied");
    }

    res.send(`
    <html><head>${baseStyle}</head><body>
    <header>Verify Certificate</header>
    <div class="card">
        <form method="POST" action="/verify" enctype="multipart/form-data">
            <input type="file" name="certificate" required />
            <button>Verify</button>
        </form>
        <a href="/verifier">Back to Dashboard</a>
    </div>
    </body></html>
    `);
});
app.post("/verify", isLoggedIn, upload.single("certificate"), async (req, res) => {

    console.log("VERIFY ROUTE TRIGGERED");

    try {

        if (req.session.role !== "Verifier") {
            return res.send("Access Denied");
        }

        if (!req.file) {
            return res.send("No file uploaded.");
        }

        const filePath = req.file.path;

        // ================= 1️⃣ FULL FILE HASH =================
        const fileBuffer = fs.readFileSync(filePath);
        const newFileHash = hashValue(fileBuffer);

        console.log("New File Hash:", newFileHash);

        const exactMatch = await Certificate.findOne({ fileHash: newFileHash });

        if (exactMatch) {
            return res.send(
                renderResult(
                    "Original Document",
                    "Exact file match found. No tampering detected.",
                    "success"
                )
            );
        }

        // ================= 2️⃣ OCR =================
        const ocrResult = await Tesseract.recognize(filePath, "eng");
        const extractedText = ocrResult.data.text;

        console.log("===== OCR OUTPUT =====");
        console.log(extractedText);
        console.log("======================");

        // ================= 3️⃣ IDENTITY CHECK =================
        const identityHash = generateIdentityFingerprint(extractedText);

        if (!identityHash) {
            return res.send(
                renderResult(
                    "Document Not Found",
                    "Unable to determine document identity.",
                    "error"
                )
            );
        }

        const storedDoc = await Certificate.findOne({ identityHash });

        if (!storedDoc) {
            return res.send(
                renderResult(
                    "Document Not Found",
                    "No matching record exists in system.",
                    "error"
                )
            );
        }

        // ================= 4️⃣ RE-EXTRACT NEW VALUES =================
        const newFields = extractImportantFields(extractedText);
        const newGrades = extractAcademicGrades(extractedText);

        let newValues = { ...newFields };

        for (let subject in newGrades) {
            newValues["grade_" + subject] = newGrades[subject];
        }

        // ================= 5️⃣ VALUE-LEVEL COMPARISON =================
        let changedFields = [];

        for (let key in storedDoc.originalValues) {

            const oldValue = storedDoc.originalValues[key];
            const newValue = newValues[key];

            // Removed field
            if (!newValue) {
                changedFields.push(
                    key.toUpperCase() + 
                    " removed (Original: '" + oldValue + "')"
                );
                continue;
            }

            // Modified field
            if (oldValue !== newValue) {
                changedFields.push(
                    key.toUpperCase() + 
                    " changed from '" + oldValue.toUpperCase() +
                    "' to '" + newValue.toUpperCase() + "'"
                );
            }
        }

        // ================= 6️⃣ FINAL DECISION =================
        if (changedFields.length === 0) {
            return res.send(
                renderResult(
                    "Identity Matched",
                    "No semantic tampering detected.",
                    "success"
                )
            );
        }

        // ================= 7️⃣ TAMPER RESPONSE =================
        return res.send(`
            <html>
            <head>
                <style>
                    body {
                        margin:0;
                        height:100vh;
                        display:flex;
                        justify-content:center;
                        align-items:center;
                        background:linear-gradient(135deg,#8e0000,#c62828);
                        font-family:Segoe UI;
                    }
                    .card {
                        background:white;
                        padding:40px;
                        border-radius:12px;
                        width:480px;
                        text-align:center;
                        box-shadow:0 15px 40px rgba(0,0,0,0.3);
                        animation:pop 0.4s ease;
                    }
                    ul {
                        text-align:left;
                        margin-top:15px;
                        font-size:15px;
                    }
                    @keyframes pop {
                        from { transform:scale(0.8); opacity:0; }
                        to { transform:scale(1); opacity:1; }
                    }
                </style>
            </head>
            <body>
                <div class="card">
                    <h2 style="color:#c62828;">Tampered Document ⚠</h2>
                    <p>The following fields were modified:</p>
                    <ul>
                        ${changedFields.map(f => `<li>${f}</li>`).join("")}
                    </ul>
                </div>
            </body>
            </html>
        `);

    } catch (err) {
        console.error("VERIFY ERROR:", err);
        res.send("Verification Error");
    }
});
/* ================= ADMIN DASHBOARD ================= */
app.get("/admin", isLoggedIn, async (req, res) => {
    const users = await User.find({ approved:false, role:{ $ne:"Admin" } });


    const list = users.length ? users.map(u => `
        <li style="margin-bottom:12px;">
            ${u.email} (${u.role})
            <form method="POST" action="/admin/approve/${u._id}" style="display:inline;">
                <button>Approve</button>
            </form>
            <form method="POST" action="/admin/reject/${u._id}" style="display:inline;">
                <button class="btn-danger">Reject</button>
            </form>
        </li>
    `).join("") : "<p>No pending users</p>";


    res.send(`
    <html><head>${baseStyle}</head><body>
    <header>Admin Dashboard</header>
    <div class="dashboard">
        <h3>Pending Users</h3>
        <ul style="list-style:none;padding:0;">${list}</ul>
        <a href="/logout" class="btn-secondary">Logout</a>
    </div>
    </body></html>
    `);
});


/* ================= ADMIN ACTIONS ================= */
app.post("/admin/approve/:id", isLoggedIn, async (req, res) => {
    await User.findByIdAndUpdate(req.params.id, { approved:true });
    res.redirect("/admin");
});


app.post("/admin/reject/:id", isLoggedIn, async (req, res) => {
    await User.findByIdAndDelete(req.params.id);
    res.redirect("/admin");
});


/* ================= UPLOAD ================= */
app.get("/upload", isLoggedIn, (req, res) => {
    res.send(`
    <html><head>${baseStyle}</head><body>
    <header>Upload Certificate</header>
    <div class="card">
        <form method="POST" action="/upload" enctype="multipart/form-data">
            <input type="file" name="certificate" required />
            <button>Upload</button>
        </form>
    </div>
    </body></html>
    `);
});

app.post("/upload", isLoggedIn, upload.single("certificate"), async (req, res) => {

    try {

        if (!req.file) {
            return res.send("No file uploaded.");
        }

        const filePath = req.file.path;

        // ================= 1️⃣ OCR =================
        const ocrResult = await Tesseract.recognize(filePath, "eng");
        const extractedText = ocrResult.data.text;

        // ================= 2️⃣ FULL FILE HASH =================
        const fileBuffer = fs.readFileSync(filePath);
        const fileHash = hashValue(fileBuffer);

        // Exact duplicate check
        const existing = await Certificate.findOne({ fileHash });
        if (existing) {
            return res.send(
                renderResult(
                    "Already Uploaded",
                    "This certificate already exists in the system.",
                    "error"
                )
            );
        }

        // ================= 3️⃣ EXTRACT STRUCTURED DATA =================
        const fields = extractImportantFields(extractedText);
        const grades = extractAcademicGrades(extractedText);

        if (Object.keys(fields).length === 0 && Object.keys(grades).length === 0) {
            return res.send(
                renderResult(
                    "Extraction Failed",
                    "Unable to extract structured data from document.",
                    "error"
                )
            );
        }

        // ================= 4️⃣ IDENTITY FINGERPRINT =================
        const identityHash = generateIdentityFingerprint(extractedText);

        if (!identityHash) {
            return res.send(
                renderResult(
                    "Identity Detection Failed",
                    "Unable to determine document identity.",
                    "error"
                )
            );
        }

        // ================= 5️⃣ STORE ORIGINAL VALUES =================
        let originalValues = {};

        // Store identity/basic fields
        for (let key in fields) {
            originalValues[key] = fields[key];
        }

        // Store academic grades
        for (let subject in grades) {
            originalValues["grade_" + subject] = grades[subject];
        }

        // ================= 6️⃣ GENERATE FIELD HASHES =================
        let fieldHashes = {};

        for (let key in originalValues) {
            fieldHashes[key] = hashValue(originalValues[key]);
        }

        // ================= 7️⃣ STORE IN DATABASE =================
        await Certificate.create({
            fileName: req.file.filename,
            filePath,
            uploadedBy: req.session.userEmail,
            fileHash,
            identityHash,
            originalValues,
            fieldHashes
        });

        return res.send(
            renderResult(
                "Upload Successful",
                "Certificate stored with structured NLP validation and integrity protection.",
                "success"
            )
        );

    } catch (err) {
        console.error("UPLOAD ERROR:", err);
        return res.send("Error processing document");
    }
});

/* ================= LOGOUT ================= */
app.get("/logout", (req, res) => {
    req.session.destroy(() => res.redirect("/login"));
});


/* ================= SERVER ================= */
app.listen(5000, () => {
    console.log("Server running on http://localhost:5000");
});




