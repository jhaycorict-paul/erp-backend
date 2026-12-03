import { connectDatabase } from "../config/database.js";
import { broadcastRealtimeEvent } from "./realtimeService.js";

let processingTimer: ReturnType<typeof setInterval> | null = null;
let processingInProgress = false;

const PROCESSING_INTERVAL_MS = 5000;

export async function processBiometricDtr(): Promise<void> {
  if (processingInProgress) return;

  processingInProgress = true;

  try {
    const pool = await connectDatabase();

    // Get the earliest Clock In and Clock Out for each employee per day.
    const result = await pool.request().query(`
      SELECT
        employeeId,
        CAST(attendanceDateTime AS DATE) AS attendanceDate,
        MIN(CASE WHEN inOutMode = 0 THEN attendanceDateTime END) AS clockInAt,
        MIN(CASE WHEN inOutMode = 1 THEN attendanceDateTime END) AS clockOutAt
      FROM dbo.test_biometric_logs
      WHERE inOutMode IN (0, 1)
      GROUP BY
        employeeId,
        CAST(attendanceDateTime AS DATE);
    `);

    let processedCount = 0;

    for (const record of result.recordset) {
      const employeeId = String(record.employeeId);
      const attendanceDate = record.attendanceDate;
      const clockInAt = record.clockInAt;
      const clockOutAt = record.clockOutAt;

      if (!clockInAt && !clockOutAt) continue;

      let status: "Incomplete" | "Complete" | "NeedsReview";

      if (clockInAt && clockOutAt) {
        status = "Complete";
      } else if (clockOutAt && !clockInAt) {
        status = "NeedsReview";
      } else {
        status = "Incomplete";
      }

      // Prevent duplicate employee/date records.
      const transaction = pool.transaction();
      let recordChanged = false;

      // These variables will hold the final DTR values.
      let finalClockInAt = clockInAt;
      let finalClockOutAt = clockOutAt;
      let finalStatus: "Incomplete" | "Complete" | "NeedsReview" = status;

      try {
        await transaction.begin();

        const existing = await transaction
          .request()
          .input("employeeId", employeeId)
          .input("attendanceDate", attendanceDate).query(`
            SELECT
              id,
              clockInAt,
              clockOutAt,
              status
            FROM dbo.test_biometric_dtr WITH (UPDLOCK, HOLDLOCK)
            WHERE employeeId = @employeeId
              AND attendanceDate = @attendanceDate;
          `);

        if (existing.recordset.length === 0) {
          await transaction
            .request()
            .input("employeeId", employeeId)
            .input("attendanceDate", attendanceDate)
            .input("clockInAt", finalClockInAt)
            .input("clockOutAt", finalClockOutAt)
            .input("status", finalStatus).query(`
              INSERT INTO dbo.test_biometric_dtr
              (
                employeeId,
                attendanceDate,
                clockInAt,
                clockOutAt,
                status
              )
              VALUES
              (
                @employeeId,
                @attendanceDate,
                @clockInAt,
                @clockOutAt,
                @status
              );
            `);

          recordChanged = true;
        } else {
          const current = existing.recordset[0];

          // Preserve the earliest Clock In.
          finalClockInAt =
            !current.clockInAt ||
            (clockInAt &&
              new Date(clockInAt).getTime() <
                new Date(current.clockInAt).getTime())
              ? clockInAt
              : current.clockInAt;

          // Preserve the earliest Clock Out.
          finalClockOutAt =
            !current.clockOutAt ||
            (clockOutAt &&
              new Date(clockOutAt).getTime() <
                new Date(current.clockOutAt).getTime())
              ? clockOutAt
              : current.clockOutAt;

          // Determine status using the final saved values.
          if (finalClockInAt && finalClockOutAt) {
            finalStatus = "Complete";
          } else if (finalClockOutAt && !finalClockInAt) {
            finalStatus = "NeedsReview";
          } else {
            finalStatus = "Incomplete";
          }

          const finalClockInTime = finalClockInAt
            ? new Date(finalClockInAt).getTime()
            : null;

          const finalClockOutTime = finalClockOutAt
            ? new Date(finalClockOutAt).getTime()
            : null;

          const currentClockInTime = current.clockInAt
            ? new Date(current.clockInAt).getTime()
            : null;

          const currentClockOutTime = current.clockOutAt
            ? new Date(current.clockOutAt).getTime()
            : null;

          const hasChanged =
            finalClockInTime !== currentClockInTime ||
            finalClockOutTime !== currentClockOutTime ||
            finalStatus !== current.status;

          if (hasChanged) {
            await transaction
              .request()
              .input("id", current.id)
              .input("clockInAt", finalClockInAt)
              .input("clockOutAt", finalClockOutAt)
              .input("status", finalStatus).query(`
                UPDATE dbo.test_biometric_dtr
                SET
                  clockInAt = @clockInAt,
                  clockOutAt = @clockOutAt,
                  status = @status,
                  updatedAt = SYSDATETIME()
                WHERE id = @id;
              `);

            recordChanged = true;
          }
        }

        await transaction.commit();

        // Broadcast only after the database transaction succeeds.
        // Send the final values, not just the newly aggregated values.
        if (recordChanged) {
          processedCount++;

          broadcastRealtimeEvent("attendance_updated", {
            employeeId,
            attendanceDate,
            clockInAt: finalClockInAt,
            clockOutAt: finalClockOutAt,
            status: finalStatus,
          });
        }
      } catch (error) {
        try {
          await transaction.rollback();
        } catch {
          // Ignore rollback errors; report the original error.
        }

        throw error;
      }
    }

    if (processedCount > 0) {
      console.log(`[DTR] Updated ${processedCount} employee/date record(s).`);
    }
  } catch (error) {
    console.error("[DTR] Processing error:", error);
  } finally {
    processingInProgress = false;
  }
}

export function startDtrProcessing(): void {
  if (processingTimer) {
    console.log("[DTR] Processing service is already running.");
    return;
  }

  console.log(
    `[DTR] Automatic processing started. Interval: ${PROCESSING_INTERVAL_MS}ms.`,
  );

  // Run once immediately, then continue every five seconds.
  void processBiometricDtr();

  processingTimer = setInterval(() => {
    void processBiometricDtr();
  }, PROCESSING_INTERVAL_MS);
}
