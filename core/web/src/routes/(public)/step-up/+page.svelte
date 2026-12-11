<script lang="ts">
	import { onMount } from 'svelte';
	import { STEP_UP_CHANNEL } from '#lib/api/step-up.js';
	import AuthCard from '#lib/components/blocks/AuthCard.svelte';
	import { CircleCheck } from '@lucide/svelte';

	onMount(() => {
		const channel = new BroadcastChannel(STEP_UP_CHANNEL);
		channel.postMessage('fresh');
		channel.close();
		window.close();
	});
</script>

<AuthCard
	title="You are signed in"
	description="Close this window to go back to Nokku."
	icon={CircleCheck}
	tone="success"
/>
