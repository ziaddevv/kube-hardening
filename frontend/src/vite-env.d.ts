/// <reference types="vite/client" />

declare module 'cytoscape-dagre' {
  import type cytoscape from 'cytoscape';
  const register: cytoscape.Ext;
  export default register;
}
