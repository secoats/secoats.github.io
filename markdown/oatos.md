---
title: "Can you capture the OatOS flags?"
published: 2025-06-17T12:00:00-04:00
updated: 2025-06-17T12:00:00-04:00
categories:
  - ctf
tags:
  - javascript
  - internal
  - pentesting
summary: Can you capture the two flags in the Oat OS terminal?
description: A small local CTF. Can you capture the two flags in the JavaScript Oat OS terminal?
---

I have hidden two easy CTF flags in the Oat OS terminal on the secoats home page. Can you find them?

The entire terminal is written in JavaScript and pretends to be an operating system. It all runs in your own browser, so don't worry about breaking anything.

Type `help` in the terminal to get started.

You can navigate through directories like in a real terminal using `cd <dir>` and `cd ..`

Use `ls` or the more detailed `ls -al` to see directory contents.

Print file contents with `cat <file>`

The two flags are located in:

```text
/home/cereal/flag.txt
/root/flag.txt
```

Being able to print the flags means you have captured them. You don't neccessarily need to be the user who owns them.
I might add more flags in the future. You don't actually win anything by capturing the flags (sorry), but you can brag about it to your fellow secoats enthusiasts.

You can also solve the challenge by reading the `.js` files, but the intended path is through the terminal. 

Have fun!