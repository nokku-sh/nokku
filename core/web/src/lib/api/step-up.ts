import { durationMs, timestampMs, type Timestamp } from '@bufbuild/protobuf/wkt';
import { Code, ConnectError, createClient } from '@connectrpc/connect';
import { toast } from 'svelte-sonner';
import { AccountService } from '#lib/gen/nokku/v1/account_pb.js';
import { AuthService, FreshSignInRequiredSchema } from '#lib/gen/nokku/v1/auth_pb.js';
import { ConfirmState } from '#lib/hooks/use-confirm.svelte.js';
import { returnTo } from '#lib/store.svelte.js';
import { plural } from './bulk';
import { authTransport, leave } from './client';
import { stepUpWithPasskey } from './passkey';

export const stepUpDialog = new ConfirmState();

// The popup's /step-up page says on this channel that the session is fresh.
export const STEP_UP_CHANNEL = 'nokku:step-up';

// Long enough for a passkey prompt or a provider round trip after the check.
const MARGIN = 30_000;

export const needsStepUp = (err: unknown) =>
	err instanceof ConnectError &&
	err.code === Code.PermissionDenied &&
	err.findDetails(FreshSignInRequiredSchema).length > 0;

let asking: Promise<boolean> | undefined;

// Calls refused at the same time share one dialog.
export function stepUp(): Promise<boolean> {
	asking ??= ask().finally(() => (asking = undefined));
	return asking;
}

// ensureFresh is for the routes outside connect, which no interceptor retries.
export async function ensureFresh(): Promise<boolean> {
	const sessions = await createClient(AccountService, authTransport)
		.listAccountSessions({})
		.then((r) => r.sessions)
		.catch(() => undefined);
	// A failed check lets the call itself report the problem.
	if (!sessions) return true;
	const freshFor = sessions.find((s) => s.current)?.freshFor;
	return (freshFor && durationMs(freshFor) > MARGIN) || stepUp().catch(() => true);
}

async function ask(): Promise<boolean> {
	const [options, { oidcIdentities, passkeys }] = await Promise.all([
		createClient(AuthService, authTransport).getLoginOptions({}),
		createClient(AccountService, authTransport).listCredentials({})
	]);
	const lastUsed = (t?: Timestamp) => (t ? timestampMs(t) : 0);
	const provider = oidcIdentities
		.toSorted((a, b) => lastUsed(b.lastUsedAt) - lastUsed(a.lastUsedAt))
		.map((i) => options.providers.find((p) => p.id === i.provider))
		.find((p) => !!p);
	const [first, alternative] = [
		options.passkey && passkeys.length > 0 && { text: 'Use passkey', onConfirm: viaPasskey },
		provider && {
			text: `Use ${provider.name}`,
			onConfirm: (_: string, signal: AbortSignal) => viaProvider(provider.id, signal)
		}
	].filter((way) => !!way);
	if (!first) return signInAgain();
	return stepUpDialog.open({
		title: 'Confirm it is you',
		description: 'This takes a sign-in from the last 10 minutes.',
		confirmText: first.text,
		destructive: false,
		abortable: true,
		onConfirm: first.onConfirm,
		alternative
	});
}

async function viaPasskey() {
	try {
		await stepUpWithPasskey();
	} catch (err) {
		// A closed prompt keeps the dialog open to try again.
		if (!(err instanceof DOMException && err.name === 'NotAllowedError')) {
			toast.error('Could not confirm', {
				description: err instanceof Error ? err.message : undefined
			});
		}
		throw err;
	}
}

// The popup must open in the click.
function viaProvider(provider: string, signal: AbortSignal): Promise<void> {
	const url = `/oidc/step-up?${new URLSearchParams({ provider, return_to: '/step-up' })}`;
	if (!window.open(url, STEP_UP_CHANNEL, 'popup,width=480,height=640')) {
		toast.error('Popup blocked', { description: 'Allow popups for this site and try again.' });
		throw new Error('popup blocked');
	}
	const channel = new BroadcastChannel(STEP_UP_CHANNEL);
	return new Promise<void>((resolve, reject) => {
		channel.onmessage = () => resolve();
		signal.onabort = () => reject(signal.reason);
	}).finally(() => channel.close());
}

// A session from an email link has nothing to confirm with in place.
async function signInAgain() {
	const { liveSessions } = await import('./terminal.svelte');
	const shells = liveSessions();
	const ok = await stepUpDialog.open({
		title: 'Sign in again?',
		description: `This takes a sign-in from the last 10 minutes.${shells ? ` ${plural(shells, 'open shell')} in this tab ${shells === 1 ? 'ends' : 'end'} with it.` : ''}`,
		confirmText: 'Sign in again',
		destructive: false
	});
	if (!ok) return false;
	await createClient(AuthService, authTransport)
		.logout({})
		.catch(() => {});
	returnTo.current = { path: location.pathname + location.search, at: Date.now() };
	leave();
	return false;
}
