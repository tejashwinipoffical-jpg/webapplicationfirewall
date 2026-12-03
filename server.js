
const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();

app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("X-XSS-Protection", "0");
    res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';"
);
    next();
});

const PORT = 3000;
const logFilePath = path.join(__dirname, "waf-logs.json");
let recentLogs = [];

// Load previously saved logs when the server starts
try {
    const savedLogs = fs.readFileSync(logFilePath, "utf8");
    recentLogs = JSON.parse(savedLogs);

    if (!Array.isArray(recentLogs)) {
        recentLogs = [];
    }
} catch (error) {
    console.log("Could not load saved logs:", error.message);
    recentLogs = [];
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// 1. Request logging middleware
app.use((req, res, next) => {
    const startTime = Date.now();

    res.on("finish", () => {
        if (req.path.startsWith("/api/")) return;

        
const event = {
    time: new Date().toISOString(),
    method: req.method,
    path: req.originalUrl,
    status: res.statusCode,
    result: res.statusCode === 403 ? "BLOCKED" : "ALLOWED",
    reason: res.locals.wafReason || "-",
    durationMs: Date.now() - startTime
};


        recentLogs.unshift(event);

        if (recentLogs.length > 200) {
            recentLogs.pop();
        }
        try {
    fs.writeFileSync(
        logFilePath,
        JSON.stringify(recentLogs, null, 2),
        "utf8"
    );
} catch (error) {
    console.error("Could not save WAF logs:", error.message);
}

        console.log("WAF event:", event);
    });

    next();
});

// 2. WAF security rules
app.use((req, res, next) => {
    const data = [
        req.originalUrl,
        JSON.stringify(req.query || {}),
        JSON.stringify(req.body || {})
    ].join(" ");
    
const userAgent = req.get("user-agent") || "";

if (/sqlmap|nikto|nmap/i.test(userAgent)) {
    res.locals.wafReason = "Suspicious Scanner";

    return res.status(403).json({
        status: "blocked",
        reason: "Suspicious Scanner",
        message: "Request blocked by the WAF"
    });
}



const rules = [
    {
        name: "SQL Injection",
        pattern: /\bUNION\s+SELECT\b|\bOR\s+1\s*=\s*1\b/i
    },
    {
        name: "XSS",
        pattern: /<script\b|javascript\s*:/i
    },
    {
        name: "Path Traversal",
        pattern: /\.\.[/\\]|%2e%2e(%2f|%5c)/i
    }
];


    const matchedRule = rules.find(rule => rule.pattern.test(data));

    if (matchedRule) {
        res.locals.wafReason = matchedRule.name;

        return res.status(403).json({
            status: "blocked",
            reason: matchedRule.name,
            message: "Request blocked by the WAF"
        });
    }

    res.locals.wafReason = "Passed basic rules";
    next();
});

// 3. Application routes
app.get("/", (req, res) => {
    res.send(`
        <h1>Web Application Firewall</h1>
        <p>WAF server is running!</p>
        <a href="/dashboard">Open Security Dashboard</a>
    `);
});

app.get("/health", (req, res) => {
    res.json({ status: "running" });
});

app.all("/demo", (req, res, next) => {
    const allowedMethods = ["GET"];

    if (!allowedMethods.includes(req.method)) {
        res.locals.wafReason = "Unsupported HTTP Method";

        return res.status(405).json({
            status: "blocked",
            reason: "Unsupported HTTP Method",
            message: "This endpoint only allows GET requests"
        });
    }

    next();
});


app.get("/demo", (req, res) => {
    res.json({
        status: "allowed",
        message: "Request passed the basic WAF rules"
    });
});

// 4. Dashboard statistics API
app.get("/api/stats", (req, res) => {
    const totalRequests = recentLogs.length;

    const blockedRequests = recentLogs.filter(
        item => item.result === "BLOCKED"
    ).length;

    const allowedRequests = recentLogs.filter(
        item => item.result === "ALLOWED"
    ).length;

    res.json({
        totalRequests,
        blockedRequests,
        allowedRequests,
        total: totalRequests,
        blocked: blockedRequests,
        allowed: allowedRequests
    });
});

// 5. Dashboard logs API
app.get("/api/logs", (req, res) => {
    res.json(recentLogs);
});

// 6. Dashboard page
app.get("/dashboard", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

// 7. Start the server
app.listen(PORT, "127.0.0.1", () => {
    console.log(`WAF running at http://127.0.0.1:${PORT}`);
    console.log(`Dashboard: http://127.0.0.1:${PORT}/dashboard`);
});

