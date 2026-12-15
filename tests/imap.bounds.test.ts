import { Exception } from "@c9up/flare";
import { afterEach, describe, expect, it } from "vitest";
import { Mailbox } from "../src/index.js";
import { ScriptedImap, type SizeAnswer } from "./support/scripted-imap.js";
import { ScriptedMailbox } from "./support/scripted-mailbox.js";

const MAX_BYTES = 1024 * 1024;
const SIXTY_MIB = 60 * 1024 * 1024;

const servers: ScriptedImap[] = [];
const boxes: Mailbox[] = [];
afterEach(async () => {
	await Promise.all(boxes.splice(0).map((box) => box.close()));
	await Promise.all(servers.splice(0).map((server) => server.close()));
});

async function scripted(size: SizeAnswer, bodyBytes: number) {
	const server = new ScriptedImap(size, bodyBytes);
	await server.listen();
	servers.push(server);
	const box = new Mailbox(
		"scripted",
		{
			host: "127.0.0.1",
			port: server.port,
			secure: false,
			allowInsecure: true,
			auth: { user: "u", pass: "p" },
		},
		{ authenticate: false, limits: { maxBytes: MAX_BYTES } },
	);
	boxes.push(box);
	return { server, box };
}

async function codeOf(run: () => Promise<unknown>): Promise<string> {
	try {
		await run();
		return "resolved";
	} catch (error) {
		return error instanceof Exception
			? (error.code ?? "no code")
			: String(error);
	}
}

describe("Mailbox — the download is bounded by maxBytes, not by the server", () => {
	it.each<SizeAnswer>(["lie", "omit"])(
		"refuses a 60 MiB message when the server's size answer is a %s",
		async (size) => {
			const { server, box } = await scripted(size, SIXTY_MIB);
			expect(await codeOf(() => box.fetch(1))).toBe(
				"E_GOLDSTONE_MESSAGE_TOO_LARGE",
			);
			// What sat in socket buffers when the client hung up, not 60 MiB.
			expect(server.bodyBytesWritten).toBeLessThan(16 * 1024 * 1024);
		},
		30_000,
	);

	it("still reads a message within the limit when the size is missing", async () => {
		const { box } = await scripted("omit", 4096);
		const message = await box.fetch(1);
		expect(message?.subject).toBe("big");
	});
});

describe("Mailbox — STARTTLS", () => {
	it("upgrades a plaintext connection when only starttls is set, as documented", async () => {
		const server = new ScriptedImap("truth", 4096, true);
		await server.listen();
		servers.push(server);
		const box = new Mailbox(
			"starttls",
			{
				host: "127.0.0.1",
				port: server.port,
				starttls: true,
				auth: { user: "u", pass: "p" },
			},
			{ authenticate: false },
		);
		boxes.push(box);
		// The scripted server declines the upgrade: what matters is that the
		// client asked for it on a plaintext connection.
		expect(await codeOf(() => box.fetch(1))).not.toBe("resolved");
		expect(server.startTlsAsked).toBe(true);
	});
});

describe("Mailbox — watch", () => {
	it("delivers a message that arrives while the backlog is being read", async () => {
		const server = new ScriptedMailbox(2, 1);
		await server.listen();
		const box = new Mailbox(
			"watched",
			{
				host: "127.0.0.1",
				port: server.port,
				secure: false,
				allowInsecure: true,
				auth: { user: "u", pass: "p" },
			},
			{ authenticate: false },
		);
		boxes.push(box);
		const seen: number[] = [];
		const all = new Promise<void>((resolve) => {
			box.watch(
				(_message, { uid }) => {
					seen.push(uid);
					if (seen.length === 3) resolve();
				},
				{ afterUid: 0, onError: () => {} },
			);
		});
		const timeout = new Promise<void>((resolve) => setTimeout(resolve, 3000));
		await Promise.race([all, timeout]);
		await box.close();
		await server.close();
		// Message 3 arrived during the FETCH of message 1: no other message
		// and no reconnection comes to deliver it.
		expect(seen).toEqual([1, 2, 3]);
	});

	it("does not deliver a UID again while its delivery outlives the connection", async () => {
		const server = new ScriptedMailbox(2);
		await server.listen();
		const box = new Mailbox(
			"reconnected",
			{
				host: "127.0.0.1",
				port: server.port,
				secure: false,
				allowInsecure: true,
				auth: { user: "u", pass: "p" },
			},
			{ authenticate: false },
		);
		boxes.push(box);
		const seen: number[] = [];
		let release = (): void => {};
		const held = new Promise<void>((resolve) => {
			release = resolve;
		});
		let started = (): void => {};
		const first = new Promise<void>((resolve) => {
			started = resolve;
		});
		let finished = (): void => {};
		const both = new Promise<void>((resolve) => {
			finished = resolve;
		});
		box.watch(
			async (_message, { uid }) => {
				seen.push(uid);
				if (seen.length === 1) {
					started();
					await held;
				}
				if (seen.length === 2) finished();
			},
			{ afterUid: 0, onError: () => {} },
		);
		await first;
		server.dropConnections();
		// Past the first reconnection (0.5 s) and its catch-up.
		await new Promise<void>((resolve) => setTimeout(resolve, 1500));
		expect(seen).toEqual([1]);
		release();
		const timeout = new Promise<void>((resolve) => setTimeout(resolve, 3000));
		await Promise.race([both, timeout]);
		await box.close();
		await server.close();
		expect(seen).toEqual([1, 2]);
	});

	it("keeps the checkpoint of a renumbered mailbox when an old delivery finishes", async () => {
		const server = new ScriptedMailbox(2);
		await server.listen();
		const box = new Mailbox(
			"renumbered",
			{
				host: "127.0.0.1",
				port: server.port,
				secure: false,
				allowInsecure: true,
				auth: { user: "u", pass: "p" },
			},
			{ authenticate: false },
		);
		boxes.push(box);
		const seen: number[] = [];
		let release = (): void => {};
		const held = new Promise<void>((resolve) => {
			release = resolve;
		});
		let started = (): void => {};
		const first = new Promise<void>((resolve) => {
			started = resolve;
		});
		let finished = (): void => {};
		const second = new Promise<void>((resolve) => {
			finished = resolve;
		});
		let renumbered = (): void => {};
		const changed = new Promise<void>((resolve) => {
			renumbered = resolve;
		});
		box.watch(
			async (_message, { uid }) => {
				seen.push(uid);
				if (seen.length === 1) {
					started();
					await held;
				}
				if (seen.length === 2) finished();
			},
			{
				afterUid: 0,
				onError: (error) => {
					if (
						error instanceof Exception &&
						error.code === "E_GOLDSTONE_UIDVALIDITY_CHANGED"
					) {
						renumbered();
					}
				},
			},
		);
		await first;
		// The server comes back renumbered: UIDs 1 and 2 are already there
		// at the reopening, so watching resumes after 2.
		server.uidValidity = 8;
		server.dropConnections();
		await changed;
		release();
		// Past the catch-up of the reopened connection.
		await new Promise<void>((resolve) => setTimeout(resolve, 300));
		// A new message, delivered by the catch-up of the next connection.
		server.count = 3;
		server.dropConnections();
		const timeout = new Promise<void>((resolve) => setTimeout(resolve, 3000));
		await Promise.race([second, timeout]);
		await box.close();
		await server.close();
		expect(seen).toEqual([1, 3]);
	});
});

describe("Mailbox — refusals that need no server", () => {
	it("refuses a mailbox that would talk without TLS", () => {
		expect(
			() =>
				new Mailbox("m", {
					host: "h",
					secure: false,
					auth: { user: "u", pass: "p" },
				}),
		).toThrow(
			expect.objectContaining({ code: "E_GOLDSTONE_INSECURE_CONNECTION" }),
		);
	});
});
