<!-- A value shown as text that copies itself when pressed, as Ark's do: it turns green a moment, and nothing moves.
     The whole value is its title. With `fill`, as wide as its cell: whole where it fits, else shortened (Fitted). -->
<script lang="ts">
  import Fitted from './Fitted.svelte';

  let { value, text = value, fill = false }: { value: string; text?: string; fill?: boolean } = $props();

  let copied = $state(0);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      copied += 1;
    } catch {
      /* the clipboard refused: nothing to show */
    }
  }
</script>

{#key copied}<button type="button" class="copy-text mono" class:fill-copy={fill} class:copied={copied > 0} title={value} aria-label={'Copy ' + value} onclick={copy}>{#if fill}<Fitted {value} />{:else}{text}{/if}</button>{/key}
