import { existsSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const WireInbox = async ({ client }) => {
	const spool = join(homedir(), ".nakata", "wire-opencode", String(process.pid));
	let sessionID;
	let draining = false;
	let waitingNotified = false;

	const pending = () => (existsSync(spool) ? readdirSync(spool).filter((name) => name.endsWith(".json")).sort() : []);

	const drain = async () => {
		if (draining) return;
		draining = true;
		try {
			const names = pending();
			if (names.length === 0) return;
			if (!sessionID) {
				if (!waitingNotified) {
					waitingNotified = true;
					await client.tui.showToast({
						body: { message: `wire: ${names.length} mesaj bekliyor, bir oturum açınca teslim edilecek`, variant: "info" },
					});
				}
				return;
			}
			for (const name of names) {
				const path = join(spool, name);
				let text;
				try {
					({ text } = JSON.parse(readFileSync(path, "utf8")));
				} catch {
					rmSync(path, { force: true });
					continue;
				}
				const result = await client.session.promptAsync({
					path: { id: sessionID },
					body: { parts: [{ type: "text", text }] },
				});
				if (result.error) return;
				rmSync(path, { force: true });
			}
			waitingNotified = false;
		} catch {
			return;
		} finally {
			draining = false;
		}
	};

	setInterval(drain, 1000).unref?.();

	return {
		event: async ({ event }) => {
			if (event.type === "message.updated" && event.properties?.info?.sessionID) {
				sessionID = event.properties.info.sessionID;
			} else if (event.type === "session.created" && event.properties?.info?.id) {
				sessionID = event.properties.info.id;
			}
		},
	};
};
