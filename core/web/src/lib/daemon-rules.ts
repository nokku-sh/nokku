import type { DaemonConfig } from '#lib/gen/nokku/v1/daemon_pb.js';

export type DaemonRule = keyof Pick<
	DaemonConfig,
	'recordSessions' | 'allowForwarding' | 'allowAgentForwarding' | 'gatewayPorts' | 'killOnRevoke'
>;

export type RuleValues = Partial<Record<DaemonRule, boolean>>;

/**
 * The SSH rules a daemon follows, named the same on the daemon and in the defaults new ones start with. A safeguard
 * works against whoever is logged in, so it takes a recent sign-in to change and goes through the safeguards call.
 * The directive is what sshd_config calls the same thing.
 */
export const daemonRules: {
	key: DaemonRule;
	title: string;
	description: string;
	directive?: string;
	safeguard?: boolean;
}[] = [
	{
		key: 'recordSessions',
		title: 'Record sessions',
		description:
			'Keep an encrypted recording of every SSH session for playback. People who log in are told.',
		safeguard: true
	},
	{
		key: 'allowForwarding',
		title: 'Port forwarding',
		description: 'People can tunnel with -L, -D and -R.',
		directive: 'AllowTcpForwarding'
	},
	{
		key: 'allowAgentForwarding',
		title: 'Agent forwarding',
		description: "A session can use the keys in the person's own ssh-agent.",
		directive: 'AllowAgentForwarding'
	},
	{
		key: 'gatewayPorts',
		title: 'Public remote forwards',
		description: 'A -R forward may listen on every address, not only on localhost.',
		directive: 'GatewayPorts'
	},
	{
		key: 'killOnRevoke',
		title: 'End processes on revoke',
		description:
			'When access ends, what the person left running is killed, like tmux or a background job. A server without cgroups only closes the connection.',
		safeguard: true
	}
];

/** One rule as a patch, typed so it fits a DaemonConfig. */
export const ruleValue = (key: DaemonRule, value: boolean): RuleValues => ({ [key]: value });

/** How many rules of a daemon are set another way than the defaults. */
export function differing(config: RuleValues | undefined, defaults: RuleValues | undefined) {
	return daemonRules.filter((r) => (config?.[r.key] ?? false) !== (defaults?.[r.key] ?? false))
		.length;
}
