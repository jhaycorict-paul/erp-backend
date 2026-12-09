import express from "express";
import cors from "cors";
import helmet from "helmet";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import { connectDatabase, sql } from "./config/database.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  startBiometricPolling,
  getBiometricPollingStatus,
} from "./services/biometricPollingService.js";
import { startDtrProcessing } from "./services/dtrProcessingService.js";
import jwt from "jsonwebtoken";
import { authenticateToken } from "./middleware/authMiddleware.js";
import { addRealtimeClient } from "./services/realtimeService.js";
import { broadcastRealtimeEvent } from "./services/realtimeService.js";

dotenv.config();

const app = express();
const execFileAsync = promisify(execFile);

app.use(helmet());

// app.use(cors({
//     origin: process.env.FRONTEND_URL || "http://localhost:5173"
// }));
app.use(
  cors({
    origin: true,
  }),
);

app.use(express.json());

// Backend health check
app.get("/api/health", (_req, res) => {
  res.json({
    success: true,
    message: "Backend API is running!",
  });
});

// MSSQL connection test
app.get("/api/db-test", authenticateToken, async (_req, res) => {
  try {
    const pool = await connectDatabase();

    const result = await pool.request().query(`
            SELECT
                @@VERSION AS serverVersion,
                DB_NAME() AS databaseName,
                GETDATE() AS serverDate
        `);

    res.json({
      success: true,
      message: "MSSQL connection successful!",
      data: result.recordset[0],
    });
  } catch (error) {
    console.error("Database test error:", error);

    res.status(500).json({
      success: false,
      message: "Unable to connect to SQL Server.",
    });
  }
});

// Register new account
app.post("/api/auth/register", async (req, res) => {
  try {
    const {
      firstName,
      middleName,
      lastName,
      email,
      company,
      password,
      agreedToTerms,
    } = req.body;

    // Validate required fields
    if (
      typeof firstName !== "string" ||
      typeof lastName !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string" ||
      !firstName.trim() ||
      !lastName.trim() ||
      !email.trim() ||
      !password
    ) {
      return res.status(400).json({
        success: false,
        message: "Please complete all required fields.",
      });
    }

    // Validate email
    const normalizedEmail = email.trim().toLowerCase();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid email address.",
      });
    }

    // Validate company
    const allowedCompanies = ["JII", "PWI", "APTI", "NRD"];

    if (!allowedCompanies.includes(company)) {
      return res.status(400).json({
        success: false,
        message: "Invalid company selection.",
      });
    }

    // Validate password
    if (password.length < 6) {
      return res.status(400).json({
        success: false,
        message: "Password must be at least 6 characters long.",
      });
    }

    // Validate terms
    if (agreedToTerms !== true) {
      return res.status(400).json({
        success: false,
        message: "Please accept the terms and conditions.",
      });
    }

    const pool = await connectDatabase();

    // Check duplicate email
    const existingUser = await pool
      .request()
      .input("Email", sql.NVarChar(255), normalizedEmail).query(`
                SELECT TOP 1 UserID
                FROM [Clone_InvProc].[dbo].[test-users]
                WHERE Email = @Email
            `);

    if (existingUser.recordset.length > 0) {
      return res.status(409).json({
        success: false,
        message: "An account with this email address is already registered.",
      });
    }

    // Hash password
    const passwordHash = await bcrypt.hash(password, 12);

    // Insert new account
    const result = await pool
      .request()
      .input("FirstName", sql.NVarChar(100), firstName.trim())
      .input(
        "MiddleName",
        sql.NVarChar(100),
        typeof middleName === "string" && middleName.trim()
          ? middleName.trim()
          : null,
      )
      .input("LastName", sql.NVarChar(100), lastName.trim())
      .input("Email", sql.NVarChar(255), normalizedEmail)
      .input("CompanyCode", sql.VarChar(10), company)
      .input("PasswordHash", sql.NVarChar(255), passwordHash)
      .input("AgreedToTerms", sql.Bit, true).query(`
                INSERT INTO [Clone_InvProc].[dbo].[test-users]
                (
                    FirstName,
                    MiddleName,
                    LastName,
                    Email,
                    CompanyCode,
                    PasswordHash,
                    AgreedToTerms,
                    TermsAcceptedAt
                )
                OUTPUT
                    INSERTED.UserID,
                    INSERTED.FirstName,
                    INSERTED.MiddleName,
                    INSERTED.LastName,
                    INSERTED.Email,
                    INSERTED.CompanyCode,
                    INSERTED.AccountStatus,
                    INSERTED.CreatedAt
                VALUES
                (
                    @FirstName,
                    @MiddleName,
                    @LastName,
                    @Email,
                    @CompanyCode,
                    @PasswordHash,
                    @AgreedToTerms,
                    SYSDATETIME()
                )
            `);

    const newUser = result.recordset[0];

    return res.status(201).json({
      success: true,
      message: "Account registered successfully.",
      user: {
        id: String(newUser.UserID),
        firstName: newUser.FirstName,
        middleName: newUser.MiddleName || "",
        lastName: newUser.LastName,
        email: newUser.Email,
        company: newUser.CompanyCode,
        status: newUser.AccountStatus,
        createdAt: newUser.CreatedAt,
      },
    });
  } catch (error: any) {
    console.error("Registration error:", error);

    // Handle duplicate email constraint
    if (error.number === 2627 || error.number === 2601) {
      return res.status(409).json({
        success: false,
        message: "An account with this email address is already registered.",
      });
    }

    return res.status(500).json({
      success: false,
      message: "Unable to register account. Please try again.",
    });
  }
});

//Login Account

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: "Email and password are required.",
      });
    }

    const pool = await connectDatabase();

    const result = await pool
      .request()
      .input("Email", sql.NVarChar(255), email.trim()).query(`
        SELECT TOP 1
          UserID,
          FirstName,
          MiddleName,
          LastName,
          Email,
          CompanyCode,
          PasswordHash,
          AccountStatus,
          CreatedAt
        FROM [Clone_InvProc].[dbo].[test-users]
        WHERE Email = @Email
      `);

    if (result.recordset.length === 0) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password.",
      });
    }

    const user = result.recordset[0];

    const passwordMatch = await bcrypt.compare(password, user.PasswordHash);

    if (!passwordMatch) {
      return res.status(401).json({
        success: false,
        message: "Invalid email or password.",
      });
    }

    if (user.AccountStatus !== "Active") {
      return res.status(403).json({
        success: false,
        message: "Your account is pending approval.",
      });
    }

    // Verify JWT configuration.
    const jwtSecret = process.env.JWT_SECRET;

    if (!jwtSecret) {
      console.error("[Auth] JWT_SECRET is not configured.");

      return res.status(500).json({
        success: false,
        message: "Authentication service is not configured.",
      });
    }

    // Generate an access token valid for 8 hours.
    const token = jwt.sign(
      {
        id: Number(user.UserID),
        email: user.Email,
      },
      jwtSecret,
      {
        expiresIn: "8h",
      },
    );

    return res.status(200).json({
      success: true,
      message: "Login successful!",
      token,
      user: {
        id: String(user.UserID),
        firstName: user.FirstName,
        middleName: user.MiddleName,
        lastName: user.LastName,
        email: user.Email,
        company: user.CompanyCode,
        status: user.AccountStatus,
        createdAt: user.CreatedAt,
      },
    });
  } catch (error) {
    console.error("Login error:", error);

    return res.status(500).json({
      success: false,
      message: "An error occurred during login.",
    });
  }
});

// Dashboard route to get all registered users
app.get("/api/users", authenticateToken, async (_req, res) => {
  try {
    const pool = await connectDatabase();

    const result = await pool.request().query(`
            SELECT
                UserID,
                FirstName,
                MiddleName,
                LastName,
                Email,
                CompanyCode,
                AccountStatus,
                CreatedAt
            FROM [Clone_InvProc].[dbo].[test-users]
            ORDER BY CreatedAt DESC
        `);

    const users = result.recordset.map((user: any) => ({
      id: String(user.UserID),
      firstName: user.FirstName,
      middleName: user.MiddleName || "",
      lastName: user.LastName,
      email: user.Email,
      company: user.CompanyCode,
      status: user.AccountStatus,
      createdAt: user.CreatedAt,
    }));

    return res.status(200).json({
      success: true,
      message: "Users retrieved successfully.",
      total: users.length,
      users,
    });
  } catch (error) {
    console.error("Get users error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve registered users.",
    });
  }
});

// ==========================================
// DTR API - GET and POST
// ==========================================

// POST /api/dtr
// Insert a new DTR record
app.post("/api/dtr", authenticateToken, async (req, res) => {
  try {
    const { userId, date, status, timeIn, timeOut } = req.body ?? {};

    const validStatuses = ["Clock In", "Clock Out", "No status yet"];

    if (!Number.isInteger(Number(userId)) || Number(userId) <= 0) {
      return res.status(400).json({
        success: false,
        message: "A valid userId is required.",
      });
    }

    if (
      typeof date !== "string" ||
      !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
      new Date(date + "T00:00:00.000Z").toISOString().slice(0, 10) !== date
    ) {
      return res.status(400).json({
        success: false,
        message: "Date must use YYYY-MM-DD format.",
      });
    }

    if (!validStatuses.includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Invalid DTR status.",
      });
    }

    const validTime = (value: unknown) =>
      value === null ||
      value === undefined ||
      (typeof value === "string" &&
        /^(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?$/.test(value));

    if (!validTime(timeIn) || !validTime(timeOut)) {
      return res.status(400).json({
        success: false,
        message: "Time must use HH:mm or HH:mm:ss format.",
      });
    }

    const normalizeTime = (value: string | null | undefined) =>
      value ? (value.length === 5 ? value + ":00" : value) : null;

    const pool = await connectDatabase();

    const result = await pool
      .request()
      .input("UserID", sql.Int, Number(userId))
      .input("WorkDate", sql.Date, date)
      .input("Status", sql.NVarChar(30), status)
      .input("TimeIn", sql.VarChar(8), normalizeTime(timeIn))
      .input("TimeOut", sql.VarChar(8), normalizeTime(timeOut)).query(`
        INSERT INTO [Clone_InvProc].[dbo].[test-dtr]
        (
          UserID,
          WorkDate,
          Status,
          TimeIn,
          TimeOut
        )
        OUTPUT INSERTED.DtrID
        VALUES
        (
          @UserID,
          @WorkDate,
          @Status,
          CONVERT(TIME(0), @TimeIn),
          CONVERT(TIME(0), @TimeOut)
        );
      `);

    return res.status(201).json({
      success: true,
      message: "DTR record created successfully.",
      dtrId: result.recordset[0].DtrID,
    });
  } catch (error) {
    const dbError = error as { number?: number; message?: string };

    if (dbError.number === 2627 || dbError.number === 2601) {
      return res.status(409).json({
        success: false,
        message: "A DTR record already exists for this employee on this date.",
      });
    }

    if (dbError.number === 547) {
      return res.status(400).json({
        success: false,
        message: "The specified employee does not exist.",
      });
    }

    console.error("POST DTR Error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to create DTR record.",
    });
  }
});

// ==========================================
// GET /api/dtr
// Retrieve DTR records
// Optional filter: ?date=YYYY-MM-DD
// ==========================================

app.get("/api/biometric/dtr", authenticateToken, async (req, res) => {
  try {
    const date = req.query.date;

    if (date !== undefined) {
      if (
        typeof date !== "string" ||
        !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
        new Date(date + "T00:00:00.000Z").toISOString().slice(0, 10) !== date
      ) {
        return res.status(400).json({
          success: false,
          message: "Date must use YYYY-MM-DD format.",
        });
      }
    }

    const pool = await connectDatabase();

    const result = await pool
      .request()
      .input("AttendanceDate", sql.Date, date ?? null).query(`
        SELECT
          id,
          employeeId,
          attendanceDate,
          clockInAt,
          clockOutAt,
          status,
          createdAt,
          updatedAt
        FROM dbo.HR_BiometricDTR
        WHERE
          (@AttendanceDate IS NULL OR attendanceDate = @AttendanceDate)
        ORDER BY
          attendanceDate DESC,
          id DESC;
      `);

    return res.status(200).json({
      success: true,
      message: "Biometric DTR records retrieved successfully.",
      total: result.recordset.length,
      records: result.recordset,
    });
  } catch (error) {
    console.error("GET Biometric DTR Error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve biometric DTR records.",
    });
  }
});

// ==========================================
// ZKTECO BIOMETRIC - READ ATTENDANCE LOGS
// ==========================================

app.get("/api/biometric/attendance", authenticateToken, async (req, res) => {
  const clientIp = req.socket.remoteAddress;

  const isLocal = ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(
    clientIp || "",
  );

  if (!isLocal) {
    return res.status(403).json({
      success: false,
      message: "Biometric access is restricted to local access.",
    });
  }

  try {
    const psScript = `
$ErrorActionPreference = 'Stop'
$zk = $null

try {
    $zk = New-Object -ComObject 'zkemkeeper.ZKEM.1'

    if (-not $zk.Connect_Net("192.168.0.16", 4370)) {
        throw "Unable to connect to MB160."
    }

    if (-not $zk.ReadGeneralLogData(1)) {
        throw "Unable to read attendance data."
    }

    $records = @()

    $enrollNumber = ""
    $verifyMode = 0
    $inOutMode = 0
    $year = 0
    $month = 0
    $day = 0
    $hour = 0
    $minute = 0
    $second = 0
    $workCode = 0

    while ($zk.SSR_GetGeneralLogData(
        1,
        [ref]$enrollNumber,
        [ref]$verifyMode,
        [ref]$inOutMode,
        [ref]$year,
        [ref]$month,
        [ref]$day,
        [ref]$hour,
        [ref]$minute,
        [ref]$second,
        [ref]$workCode
    )) {
        $records += [PSCustomObject]@{
            employeeId = $enrollNumber
            year = $year
            month = $month
            day = $day
            hour = $hour
            minute = $minute
            second = $second
            verifyMode = $verifyMode
            inOutMode = $inOutMode
            workCode = $workCode
        }
    }

    [PSCustomObject]@{
        success = $true
        count = $records.Count
        records = @($records)
    } | ConvertTo-Json -Depth 5 -Compress
}
finally {
    if ($null -ne $zk) {
        $zk.Disconnect()
    }
}
`;

    const encodedScript = Buffer.from(psScript, "utf16le").toString("base64");

    const { stdout } = await execFileAsync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        encodedScript,
      ],
      {
        windowsHide: true,
        timeout: 30000,
        maxBuffer: 5 * 1024 * 1024,
      },
    );

    const data = JSON.parse(stdout.trim());

    return res.status(200).json(data);
  } catch (error: any) {
    console.error("MB160 attendance error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve MB160 attendance records.",
      details: error.stderr?.toString() || error.message,
    });
  }
});

const PORT = Number(process.env.PORT || 5000);

app.get("/api/biometric/status", authenticateToken, (req, res) => {
  try {
    const status = getBiometricPollingStatus();

    return res.status(200).json({
      success: true,
      message: "Biometric polling status retrieved successfully.",
      data: status,
    });
  } catch (error: any) {
    console.error("Biometric status error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve biometric polling status.",
    });
  }
});

app.get("/api/biometric/logs", authenticateToken, async (req, res) => {
  try {
    const pool = await connectDatabase();

    const result = await pool.request().query(`
      SELECT
        id,
        employeeId,
        attendanceDateTime,
        verifyMode,
        inOutMode,
        workCode,
        deviceIp,
        importedAt
      FROM dbo.HR_BiometricLogs
      ORDER BY attendanceDateTime DESC;
    `);

    return res.status(200).json({
      success: true,
      count: result.recordset.length,
      records: result.recordset,
    });
  } catch (error: any) {
    console.error("Biometric logs error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve biometric attendance logs.",
    });
  }
});

// Authenticated real-time SSE connection
app.get("/api/realtime/events", authenticateToken, (req, res) => {
  res.status(200);

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");

  res.flushHeaders();

  addRealtimeClient(res);

  res.write(
    `event: connected\ndata: ${JSON.stringify({
      success: true,
      message: "Realtime connection established.",
    })}\n\n`,
  );

  console.log("[SSE] Client connected.");
});

// TEMPORARY: Test real-time notifications
// app.post("/api/realtime/test", authenticateToken, (req, res) => {
//   broadcastRealtimeEvent("attendance_updated", {
//     employeeId: "TEST-001",
//     attendanceDate: "2026-12-03",
//     clockInAt: "2026-12-03T08:00:00",
//     clockOutAt: null,
//     status: "Incomplete",
//     test: true,
//   });

//   res.json({
//     success: true,
//     message: "Test attendance event broadcast successfully.",
//   });
// });

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`Local: http://localhost:${PORT}`);
  console.log(`LAN: http://192.168.0.223:${PORT}`);

  startBiometricPolling();
  startDtrProcessing();
});
