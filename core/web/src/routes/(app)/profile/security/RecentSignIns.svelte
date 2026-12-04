<script lang="ts">
	import { describeAgent } from '#lib/agent.js';
	import { user } from '#lib/api/user.svelte.js';
	import { eventMethod, outcomeOf } from '#lib/components/audit/audit.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Skeleton } from '#lib/components/ui/skeleton/index.js';
	import { formatTs } from '#lib/utils.js';
	import { MonitorSmartphone } from '@lucide/svelte';

	const me = user.self();

	const feed = user.activity(
		() => ({ actions: ['Login', 'LoginDenied'] }),
		() => !!me.data?.id,
		5
	);
	const signIns = $derived(feed.data?.events ?? []);

	const dot = { succeeded: 'bg-success', denied: 'bg-warning', failed: 'bg-destructive' };
</script>

<section class="flex flex-col gap-3">
	<div class="flex min-h-8 items-center justify-between gap-2">
		<h2 class="text-sm font-medium text-muted-foreground">Recent sign-ins</h2>
		<Button size="sm" variant="ghost" href="/profile/activity?view=signins">View all</Button>
	</div>
	{#if feed.isLoading}
		<Skeleton class="h-24 w-full" />
	{:else if signIns.length}
		<ol class="ml-1.5 text-sm">
			{#each signIns as e (e.id)}
				<li class="relative flex gap-4 border-l-2 pb-5 pl-5 last:border-transparent last:pb-0">
					<span
						class={['absolute top-1 -left-1.75 size-3 rounded-full', dot[outcomeOf(e)]]}
						aria-hidden="true"
					></span>
					<p class="min-w-0 flex-1">
						<span class="font-medium">{e.ok ? 'Signed in' : 'Sign-in denied'}</span>
						<span class="text-muted-foreground">
							{[eventMethod(e), describeAgent(e.userAgent), e.ip].filter(Boolean).join(' · ')}
						</span>
					</p>
					<time class="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
						{formatTs(e.timestamp, 'relative')}
					</time>
				</li>
			{/each}
		</ol>
	{:else}
		<p class="flex items-center gap-2 text-sm text-muted-foreground">
			<MonitorSmartphone class="size-4" /> No sign-ins recorded yet.
		</p>
	{/if}
</section>
