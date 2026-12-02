
import sql from "mssql";
import dotenv from "dotenv";

dotenv.config();

const dbConfig: sql.config = {
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    server: process.env.DB_SERVER || "localhost",
    port: Number(process.env.DB_PORT || 1433),
    database: process.env.DB_NAME,

    options: {
        encrypt: false,
        trustServerCertificate: true
    },

    pool: {
        max: 10,
        min: 0,
        idleTimeoutMillis: 30000
    },

    connectionTimeout: 15000,
    requestTimeout: 30000
};

let pool: sql.ConnectionPool | null = null;

export const connectDatabase = async () => {
    if (pool?.connected) {
        return pool;
    }

    try {
        pool = await new sql.ConnectionPool(dbConfig).connect();

        console.log("MSSQL 2014 connected successfully!");

        return pool;
    } catch (error) {
        pool = null;
        console.error("MSSQL connection failed:", error);
        throw error;
    }
};

export { sql };
