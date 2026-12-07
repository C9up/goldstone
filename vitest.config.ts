import { configDefaults, defineConfig } from "vitest/config";

// The IMAP suite needs a test mail server (GreenMail) on
// GOLDSTONE_IMAP_TEST_PORT and GOLDSTONE_SMTP_TEST_PORT. CI always starts one
// and refuses to run without it (tests/support/imap.ts). Elsewhere, with no
// ports, the suite is left out of the run and said so, and the coverage floor
// is the one the other suites reach on their own: the full floor below can
// only be met with the IMAP suite running.
const imapSuite = "tests/imap.integration.test.ts";
const port = (name: string): number => Number(process.env[name] ?? 0);
const withoutImap =
	!(
		port("GOLDSTONE_IMAP_TEST_PORT") > 0 &&
		port("GOLDSTONE_SMTP_TEST_PORT") > 0
	) && process.env.CI === undefined;
if (withoutImap) {
	console.warn(
		`[goldstone] GOLDSTONE_IMAP_TEST_PORT / GOLDSTONE_SMTP_TEST_PORT are not set: ${imapSuite} does not run and the coverage floor is the one without it. Start GreenMail and set both to run it.`,
	);
}

export default defineConfig({
	test: {
		exclude: withoutImap
			? [...configDefaults.exclude, imapSuite]
			: configDefaults.exclude,
		coverage: {
			provider: "v8",
			include: ["src/**"],
			// `src/vendor/**` is generated from scripts/vendor/ and identical in every
			// package that carries it; the generated native surface is the Rust's.
			exclude: ["src/**/*.d.ts", "src/native/generated.ts", "src/vendor/**"],
			reporter: ["text-summary", "json-summary"],
			// A floor, not a target: set just under what the suite covers today.
			// Branches sit lower because the loader's "binary missing" and "binary
			// failed to load" paths cannot run where the binary loads.
			// The full floor is measured with the IMAP test server up, as CI runs
			// it, and set under the CI run's figures: the reconnect path's timing
			// varies by machine. The floor without it is measured the same way on
			// the other suites alone.
			thresholds: withoutImap
				? {
						lines: 88,
						statements: 85,
						branches: 75,
						functions: 77,
					}
				: {
						lines: 95,
						statements: 91,
						branches: 75,
						functions: 86,
					},
		},
	},
});
