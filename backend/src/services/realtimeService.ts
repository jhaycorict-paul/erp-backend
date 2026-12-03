
import type { Response } from "express";

const connectedClients = new Set<Response>();

export function addRealtimeClient(res: Response): void {
  connectedClients.add(res);

  res.on("close", () => {
    connectedClients.delete(res);
  });
}

export function broadcastRealtimeEvent(
  event: string,
  data: unknown,
): void {
  const message = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;

  for (const client of connectedClients) {
    try {
      client.write(message);
    } catch {
      connectedClients.delete(client);
    }
  }
}

export function getConnectedClientCount(): number {
  return connectedClients.size;
}
