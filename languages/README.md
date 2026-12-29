# Languages

The window and its guide speak English, French, German, Dutch and Chinese. **Most of the
translations were made by AI.** They need people who speak the language to say which words
are right.

## Something could be said better

[Tell us](https://github.com/hgerding/harms-network-scanner/issues), also when it is only one word.
Say which language it is, what is there now, and what it should be.

## Adding a language

You need a text editor, such as Notepad, and you do not have to be a programmer. The example here is
Spanish, whose code is `es`.

| File | What it is |
| --- | --- |
| `es.txt` | The words of the window: menus, buttons and messages |
| `es.guide.txt` | The guide in Spanish. It can wait: without it, the English one shows |
| [template.txt](template.txt) | The English texts, to copy for `es.txt` |
| [template.guide.txt](template.guide.txt) | The English guide, to copy for `es.guide.txt` |

1. In the program, open Settings, "Languages". Press "Save the templates" and then "Open the folder".
2. Copy `template.txt` in that folder and name the copy `es.txt`. If your computer hides ".txt" at the
   end of names, type only `es`.
3. Open it, and fill in the two lines below the explanation, such as `Language: Español`.
4. Write your words on the empty line below each English text, and leave the lines with `#` and `=` as
   they are:

   ```
   = History
   Historial
   ```

5. Save the file as plain text, in UTF-8.
6. Press "Check languages" and choose your language at the top right. Nothing has to be compiled, and
   the program does not have to start again. Settings names the lines that need another look.
7. Copy `template.guide.txt` to `es.guide.txt` for the guide, when you want to.
8. Share your files: press "New issue" on [this page](https://github.com/hgerding/harms-network-scanner/issues)
   and drag them into the text field, so that they can come with the next version.

The program reads every file in that folder that is named after a language, so nothing else has to be
set. The page "Languages" in the program's guide has the same steps with more explanation, and what to
check when a language is not in the menu.

## How long a text can be

The guide can be as long as you want. Menus, buttons and headings can not. They have a fixed place,
so that the window looks the same in every language. The template says next to each text how many
letters fit; a Chinese, Japanese or Korean letter counts as two.

## What the program does with a mistake

Only what is known to be good is used, and English shows for the rest.

| In the file | In the window |
| --- | --- |
| A text is missing, or has other words in braces than English | That text shows in English, the rest still works |
| A text has a control character, a hidden one, web code or a link of its own, or no words | The same |
| A text is not one of this program's, or comes twice | It is left out |
| A text is too long for its place | It is cut off where its place ends |
| A page of the guide is missing, or has one of these things in it | The English page shows |
| The file is not UTF-8 text, or is larger than 1 MB | It is not used |

"Check languages" under Settings, or `harms-network-scanner languages check --details`, names every line
that is left out and why. A language file is only ever shown as plain text. It cannot run anything, open a
link or change a setting.

## For programmers

- The files here are built into the program. A new one also needs a line in `READY` in
  `src/words.rs`.
- `t("…")` in the window's code looks up an English text. `cargo test` fails when the template
  lacks a text that the window shows, when a language here lacks one, or when one is too long.
- `template.guide.txt` is made from `GUIDE.md` and `guide-steps.txt`. After a change to the guide,
  `cargo test` writes it anew and fails once; run it again.
