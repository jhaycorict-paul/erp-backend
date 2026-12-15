import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { connectDatabase, sql } from "../config/database.js";

const execFileAsync = promisify(execFile);

const BIOMETRIC_DEVICES = [
  { name: "MB160", ip: "192.168.0.16", port: 4370 },
  { name: "KF160-01", ip: "192.168.0.18", port: 4370 },
  { name: "KF160-02", ip: "192.168.0.15", port: 4370 },
];

const POLLING_INTERVAL = 5000;

interface BiometricDevice {
  name: string;
  ip: string;
  port: number;
}

interface BiometricRecord {
  employeeId: string;
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
  verifyMode: number;
  inOutMode: number;
  workCode: number;
}

interface BiometricResponse {
  success: boolean;
  count: number;
  records: BiometricRecord[];
}

interface DevicePollingStatus {
  lastSuccessfulPoll: string | null;
  lastPollError: string | null;
  isPolling: boolean;
}

let pollingStarted = false;
let pollingInProgress = false;

const deviceStatuses: Record<string, DevicePollingStatus> = {};

for (const device of BIOMETRIC_DEVICES) {
  deviceStatuses[device.ip] = {
    lastSuccessfulPoll: null,
    lastPollError: null,
    isPolling: false,
  };
}

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

function buildAttendanceDateTime(record: BiometricRecord): string | null {
  const { year, month, day, hour, minute, second } = record;

  if (
    !Number.isInteger(year) ||
    !Number.isInteger(month) ||
    !Number.isInteger(day) ||
    !Number.isInteger(hour) ||
    !Number.isInteger(minute) ||
    !Number.isInteger(second)
  ) {
    return null;
  }

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    return null;
  }

  const dateCheck = new Date(Date.UTC(year, month - 1, day));

  if (
    dateCheck.getUTCFullYear() !== year ||
    dateCheck.getUTCMonth() !== month - 1 ||
    dateCheck.getUTCDate() !== day
  ) {
    return null;
  }

  return `${year}-${pad(month)}-${pad(day)}T${pad(hour)}:${pad(minute)}:${pad(second)}`;
}

async function readDeviceAttendance(
  device: BiometricDevice,
): Promise<BiometricRecord[]> {
  const psScript = `
$ErrorActionPreference = 'Stop'
$zk = $null

try {
    $zk = New-Object -ComObject 'zkemkeeper.ZKEM.1'

    if (-not $zk.Connect_Net("${device.ip}", ${device.port})) {
        throw "Unable to connect to ${device.name}."
    }

    if (-not $zk.ReadGeneralLogData(1)) {
        throw "Unable to read attendance data from ${device.name}."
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
            employeeId = [string]$enrollNumber
            year = [int]$year
            month = [int]$month
            day = [int]$day
            hour = [int]$hour
            minute = [int]$minute
            second = [int]$second
            verifyMode = [int]$verifyMode
            inOutMode = [int]$inOutMode
            workCode = [int]$workCode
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

  const response = JSON.parse(stdout.trim()) as BiometricResponse;

  if (!response.success) {
    throw new Error(`${device.name} returned an unsuccessful response.`);
  }

  if (!Array.isArray(response.records)) {
    return [];
  }

  return response.records;
}

async function importAttendanceRecords(
  records: BiometricRecord[],
  deviceIp: string,
): Promise<{ inserted: number; skipped: number }> {
  const pool = await connectDatabase();

  let inserted = 0;
  let skipped = 0;

  for (const record of records) {
    const employeeId = String(record.employeeId ?? "").trim();
    const attendanceDateTime = buildAttendanceDateTime(record);

    if (!employeeId || !attendanceDateTime) {
      skipped++;
      continue;
    }

    try {
      const result = await pool
        .request()
        .input("EmployeeId", sql.NVarChar(50), employeeId)
        .input("AttendanceDateTime", sql.VarChar(19), attendanceDateTime)
        .input("VerifyMode", sql.Int, Number(record.verifyMode) || 0)
        .input("InOutMode", sql.Int, Number(record.inOutMode) || 0)
        .input("WorkCode", sql.Int, Number(record.workCode) || 0)
        .input("DeviceIp", sql.VarChar(45), deviceIp).query(`
          INSERT INTO dbo.HR_BiometricLogs
          (
            employeeId,
            attendanceDateTime,
            verifyMode,
            inOutMode,
            workCode,
            deviceIp
          )
          OUTPUT INSERTED.id
          SELECT
            @EmployeeId,
            CONVERT(DATETIME2(0), @AttendanceDateTime, 126),
            @VerifyMode,
            @InOutMode,
            @WorkCode,
            @DeviceIp
          WHERE NOT EXISTS
          (
            SELECT 1
            FROM dbo.HR_BiometricLogs
            WHERE employeeId = @EmployeeId
              AND attendanceDateTime =
                CONVERT(DATETIME2(0), @AttendanceDateTime, 126)
              AND deviceIp = @DeviceIp
          );
        `);

      if (result.recordset.length > 0) {
        inserted++;
      } else {
        skipped++;
      }
    } catch (error) {
      const dbError = error as { number?: number };

      if (dbError.number === 2627 || dbError.number === 2601) {
        skipped++;
        continue;
      }

      throw error;
    }
  }

  return { inserted, skipped };
}

async function pollBiometricDevice(): Promise<void> {
  if (pollingInProgress) {
    return;
  }

  pollingInProgress = true;

  try {
    for (const device of BIOMETRIC_DEVICES) {
      const status = deviceStatuses[device.ip];

      if (!status) {
        console.error(
          `[Biometric] No polling status found for ${device.name} (${device.ip}).`,
        );
        continue;
      }

      status.isPolling = true;

      try {
        const records = await readDeviceAttendance(device);

        const result = await importAttendanceRecords(records, device.ip);

        status.lastSuccessfulPoll = new Date().toISOString();
        status.lastPollError = null;

        if (result.inserted > 0) {
          console.log(
            `[Biometric] ${device.name} (${device.ip}): Imported ${result.inserted} new record(s). Skipped: ${result.skipped}.`,
          );
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);

        status.lastPollError = message;

        console.error(
          `[Biometric] ${device.name} (${device.ip}) polling error:`,
          message,
        );
      } finally {
        status.isPolling = false;
      }
    }
  } finally {
    pollingInProgress = false;
  }
}

export function startBiometricPolling(): void {
  if (pollingStarted) {
    return;
  }

  pollingStarted = true;

  console.log(
    `[Biometric] Background polling started. Devices: ${BIOMETRIC_DEVICES.length}. Interval: ${POLLING_INTERVAL / 1000} seconds.`,
  );

  void pollBiometricDevice();

  setInterval(() => {
    void pollBiometricDevice();
  }, POLLING_INTERVAL);
}

export function getBiometricPollingStatus() {
  const mb160Status = deviceStatuses["192.168.0.16"] ?? {
    lastSuccessfulPoll: null,
    lastPollError: null,
    isPolling: false,
  };

  return {
    pollingStarted,
    pollingInProgress,
    pollingIntervalMs: POLLING_INTERVAL,

    // Keep these existing fields for compatibility.
    deviceIp: "192.168.0.16",
    lastSuccessfulPoll: mb160Status.lastSuccessfulPoll,
    lastPollError: mb160Status.lastPollError,

    // New individual device statuses.
    devices: BIOMETRIC_DEVICES.map((device) => ({
      name: device.name,
      ip: device.ip,
      port: device.port,
      ...deviceStatuses[device.ip],
    })),
  };
}
