# Languages

The window and its guide speak English, French, German, Dutch and Chinese. **Most of the
translations were made by AI.** They need people who speak the language to say which words
are right.

## Something could be said better

[Tell us](https://github.com/hgerding/harms-network-scanner/issues), also when it is only one word.
Say which language it is, what is there now, and what it should be.

## Adding a language

You need a text editor, and you do not have to be a programmer.

1. In the program, open Settings, "Languages", and press "Save the templates". You can also take
   them from this folder: [template.txt](template.txt) has the words of the window and
   [template.guide.txt](template.guide.txt) the guide.
2. Follow the steps at the top of each. The guide can wait: without it, the English one shows.
3. Press "Look for new files". Your language is in the menu, and Settings names the lines that need
   another look. Nothing has to be compiled.
4. Share your files on the [same page](https://github.com/hgerding/harms-network-scanner/issues), so
   that they can come with the next version.

## How long a text can be

The guide can be as long as you want. Menus, buttons and headings can not. They have a fixed place,
so that the window looks the same in every language. The template says next to each text how many
letters fit; a Chinese, Japanese or Korean letter counts as two.

## What the program does with a mistake

| In the file | In the window |
| --- | --- |
| A text is missing or broken | That text shows in English, the rest still works |
| A text is too long for its place | It is cut off where its place ends |
| A page of the guide is missing | The English page shows |
| The file cannot be read, or is larger than 1 MB | English, and Settings says why |

A language file is only ever shown as plain text. It cannot run anything, open a link or change a
setting, and invisible letters and letters that turn the direction of a text are taken out.

## For programmers

- The files here are built into the program. A new one also needs a line in `READY` in
  `src/gui/language.rs`.
- `t("…")` in the window's code looks up an English text. `cargo test` fails when the template
  lacks a text that the window shows, when a language here lacks one, or when one is too long.
- `template.guide.txt` is made from `GUIDE.md` and `guide-steps.txt`. After a change to the guide,
  `cargo test` writes it anew and fails once; run it again.
