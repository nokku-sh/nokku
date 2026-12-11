export type ConfirmOptions = {
	title: string;
	description?: string;
	/** Defaults to "Delete" for destructive dialogs, "Confirm" otherwise. */
	confirmText?: string;
	/** Defaults to true, most confirmations guard a delete or revoke. */
	destructive?: boolean;
	/** The user must type this exact text before confirming. */
	typeToConfirm?: string;
	/** Asks for a value (e.g. the current password), passed to onConfirm. */
	input?: { label: string; type?: 'text' | 'password' };
	/** Runs with a spinner. The dialog stays open if it throws. */
	onConfirm?: (value: string, signal: AbortSignal) => unknown;
	/** Keeps Cancel on while onConfirm runs, Cancel then aborts its signal. */
	abortable?: boolean;
	/** A second way to confirm, shown next to the first. */
	alternative?: { text: string; onConfirm: (value: string, signal: AbortSignal) => unknown };
};

export class ConfirmState {
	shown = $state(false);
	options = $state<ConfirmOptions | null>(null);
	value = $state('');
	pending = $state<'confirm' | 'alternative' | false>(false);
	#resolve: ((ok: boolean) => void) | undefined;
	#abort: AbortController | undefined;

	open(options: ConfirmOptions) {
		this.#resolve?.(false);
		this.shown = true;
		this.options = options;
		this.value = '';
		this.pending = false;
		return new Promise<boolean>((resolve) => (this.#resolve = resolve));
	}

	async accept(which: 'confirm' | 'alternative' = 'confirm') {
		const options = this.options;
		if (!options || !this.shown) return;
		const run = which === 'confirm' ? options.onConfirm : options.alternative?.onConfirm;
		if (run) {
			this.pending = which;
			this.#abort = new AbortController();
			try {
				await run(this.value, this.#abort.signal);
			} catch {
				// The global mutation handler already toasted it.
				return;
			} finally {
				this.pending = false;
			}
		}
		this.#settle(true);
	}

	cancel() {
		if (this.pending && !this.options?.abortable) return;
		this.#abort?.abort();
		this.#settle(false);
	}

	#settle(ok: boolean) {
		this.#resolve?.(ok);
		this.#resolve = undefined;
		this.shown = false;
	}
}

export const confirmState = new ConfirmState();

// confirm opens the app-wide ConfirmDialog and resolves once the user decides.
export const confirm = (options: ConfirmOptions) => confirmState.open(options);
