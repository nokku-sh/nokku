<script lang="ts">
	import type { AccessGraphFilter } from '#lib/api/targets.svelte.js';
	import { util } from '#lib/api/workspaces.svelte.js';
	import ExportMenu from '#lib/components/blocks/ExportMenu.svelte';
	import { ClipboardCheck } from '@lucide/svelte';

	interface Props {
		/** Exports only this part, without it the whole workspace. */
		filter?: AccessGraphFilter;
	}

	let { filter }: Props = $props();

	const exportReport = util.exportAccessReport();
</script>

<ExportMenu
	label={filter ? 'Access report for this selection' : 'Access report'}
	hint="Who can log in where, and when they last got a certificate there. Grants unused for 90 days are marked stale."
	icon={ClipboardCheck}
	feature="access_review"
	pending={exportReport.isPending}
	onExport={(format) => exportReport.mutate({ format, filter })}
/>
