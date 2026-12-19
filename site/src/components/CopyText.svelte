<!-- A value shown as text that copies itself when pressed, as Ark's do: it turns green a moment, and nothing moves.
     The whole value is its title. -->
<script lang="ts">
  let { value, text = value }: { value: string; text?: string } = $props();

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

{#key copied}<button type="button" class="copy-text mono" class:copied={copied > 0} title={value} aria-label={'Copy ' + value} onclick={copy}>{text}</button>{/key}
