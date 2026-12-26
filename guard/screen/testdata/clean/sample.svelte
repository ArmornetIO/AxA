<script lang="ts">
  let name = $state("world");

  function greet(n: string): string {
    return `Hello, ${n}!`;
  }
</script>

<main>
  <h1>{greet(name)}</h1>
  <input bind:value={name} placeholder="Enter name" />
</main>

<style>
  main {
    font-family: sans-serif;
    padding: 1rem;
  }
</style>
