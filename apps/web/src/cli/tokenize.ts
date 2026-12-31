// Splits a command line into words. This is NOT a shell: nothing is expanded or substituted, and a line that
// tries to use shell operators is refused instead of being half-understood (ADR 0028).

/** A mistake in what was typed; the message is shown to the user as is. */
export class CommandError extends Error {}

const OPERATOR = /^(\|\|?|&&?|;|\d?>>?|<<?)$/;

/** Words of `line`. "double" and 'single' quotes keep spaces together; everything inside a word is literal text. */
export function tokenize(line: string): string[] {
  const words: string[] = [];
  let word = "", inWord = false, quoted = false, quote = "";
  const end = () => {
    if (!inWord) return;
    if (!quoted && (OPERATOR.test(word) || word.endsWith(";")))
      throw new CommandError(`${JSON.stringify(word)} is not supported: this is not a system shell (use the Shell tab for that), so there are no pipes, redirects or chained commands. Put quotes around it if it is part of a name.`);
    words.push(word);
    word = ""; inWord = false; quoted = false;
  };
  for (const ch of line) {
    if (quote) { if (ch === quote) quote = ""; else word += ch; }
    else if (ch === '"' || (ch === "'" && !inWord)) { quote = ch; inWord = true; quoted = true; } // O'Brien keeps its '
    else if (/\s/.test(ch)) end();
    else { word += ch; inWord = true; }
  }
  if (quote) throw new CommandError(`missing closing ${quote}`);
  end();
  return words;
}
