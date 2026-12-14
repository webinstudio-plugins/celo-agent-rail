declare module 'solc' {
  interface SolcCompiler {
    compile(input: string): string;
    version(): string;
  }
  const solc: SolcCompiler;
  export default solc;
}
