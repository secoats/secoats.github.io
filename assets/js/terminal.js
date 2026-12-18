'use strict';
// author: secoats
// note: Yes you can solve the CTF by reading this source code,
// but it is more fun to do it regular way via the terminal
(function(){
const elementInput = "pseudo-terminal-input";
const elementOutput = "pseudo-terminal-results";

const d = (new Date()).toString();
let banner = "Last Login: " + d;
banner += `
Welcome to OatOS release 0.2 (Cereal) Kernel 0.0.2-42

 ██████╗  █████╗ ████████╗     ██████╗ ███████╗
██╔═══██╗██╔══██╗╚══██╔══╝    ██╔═══██╗██╔════╝
██║   ██║███████║   ██║       ██║   ██║███████╗
██║   ██║██╔══██║   ██║       ██║   ██║╚════██║
╚██████╔╝██║  ██║   ██║       ╚██████╔╝███████║
 ╚═════╝ ╚═╝  ╚═╝   ╚═╝        ╚═════╝ ╚══════╝

OatOS comes with ABSOLUTELY NO WARRANTY, to the extend permitted by applicable law.

Welcome back 'guest'!

Oat fact of the day: Rolled oats are steamed before they're flattened.

Type 'help' to see available commands.

`;

const helpMessage = `
  cat [file]             Print file content
  cd                     Change Directory
  clear                  Clear terminal content
  gid                    Like git, just cheaper
  hash [input]           Create SHA256 hash of input (no spaces allowed)
  help                   Print this message
  id                     Print current user groups
  ls [-al] [path]        List directory contents (-al shows the directory path)
  motd                   Print the welcome "message of the day" 
  pwd                    Print current/working directory
  whoami                 Print current user name
  su <user>              Switch user
  exit                   Return to the previous account
`;

const aboutSecoats = `
This is a blog about computer networks, network security, security research and tools for pentesting.
`;

const catAvatarArt = String.raw` /\_/\
( o.o )
 > ^ <`;

const duckAvatarArt = String.raw`  __
<(o )___
 (_____/`;

const dogAvatarArt = String.raw` / \__
(    @\___
 /         O
/   (_____/`;

const answer = `
¯\\_(ツ)_/¯
`;

const secret = `
Just kidding, nothing to see here. Maybe look elsewhere?
`;

const aboutOatos = `
This shell is pretending to be a *nix operating system. But it's really just some cheap JavaScript (sorry!).

I have added two (easy) flags for you to capture. Can you find them?
`;

const oatpatrolExecutableText = "OatOS executable";

const oatpatrolGuide = `
Oatpatrol
Location: /usr/local/bin/oatpatrol
Highscore Avatars: /usr/share/oatpatrol/avatars/

Launch: oatpatrol
Show your current high score: oatpatrol scores
Reset your high score: oatpatrol reset
`;

const oatFact = "Rolled oats are steamed before they're flattened.";
const factsConfig = `# cooloatfacts MOTD updater
OATOS_HOST=localhost
FACTS_FILE=facts.txt

# Censored credentials! The updater now asks for a login.
OATOS_USER=
OATOS_PASSWORD=
`;

const factsReadme = `
# cooloatfacts

Publishes an oat fact to the OatOS message of the day.
The updater reads its connection settings from oatbrief.conf.

Edit facts.txt to change what appears at the top of the terminal.
Keep each fact on its own line.
`;

const factsRefreshScript = `#!/bin/sh
# Connection settings are in oatbrief.conf
set -eu
. ./oatbrief.conf
head -n 1 "$FACTS_FILE" | oatos-motd --host "$OATOS_HOST"
`;

class File {
    constructor(name, user, group, parent) {
        this.name = name;
        this.user = user;
        this.group = group;
        this.parent = parent;

        if(!!parent && parent instanceof Directory) {
            this.parent.addFile(this);
        }
    }
    getName() {
        return this.name;
    }
    getUser() {
        return this.user;
    }
    getGroup() {
        return this.group;
    }
    getPathString() {
        let result = this.name;
        result += "/";
        let next = this.parent;

        while(!!next) {
            result = next.name + "/" + result;
            next = next.parent;
        }
        return result;
    }
}

class ContentFile extends File {
    constructor(name, user, group, parent, content) {
        super(name, user, group, parent);
        this.content = content;
    }
    getContent() {
        return this.content;
    }
    setContent(content) {
        this.content = content;
    }
}

class FlagFile extends ContentFile {
    constructor(user, group, parent, encryptedFlag) {
        super("flag.txt", user, group, parent, "");
        this.encryptedFlag = encryptedFlag;
    }

    async unlock(code) {
        this.setContent(await this.renderWithKey(await deriveFlagKey(code, this.encryptedFlag)));
    }

    renderWithKey(key) {
        return decryptFlag(key, this.encryptedFlag);
    }

    lock() {
        this.setContent("");
    }
}

class Directory extends File {
    constructor(name, user, group, parent) {
        super(name, user, group, parent);
        this.children = new Map();
    }
    addFile(file) {
        if(file instanceof File)
            this.children.set(file.name, file);
    }
    getChildrenArray() {
        console.log(this.children);
        let items = Array.from(this.children.values());
        items.sort(function (a, b) {
            return a.getName().toLowerCase().localeCompare(b.getName().toLowerCase());
        });

        console.log(items);

        return items;
    }
}

/**
 * Files and Directories
 */
const rootDir = new Directory("", "root", "root", null);
const etcDir = new Directory("etc", "root", "root", rootDir);
new ContentFile("motd", "root", "root", etcDir, banner);
const homeDir = new Directory("home", "root", "root", rootDir);
const rootUserDir = new Directory("root", "root", "root", rootDir);
const varDir = new Directory("var", "root", "root", rootDir);
const tmpDir = new Directory("tmp", "root", "root", rootDir);
const guestHomeDir = new Directory("guest",'guest', 'guest', homeDir);

const secretFile = new ContentFile(".supersecret", 'guest', 'noob', guestHomeDir, secret);
const aboutFile = new ContentFile("about.txt", 'guest', 'guest', guestHomeDir, aboutSecoats);
const oatosFile = new ContentFile("oat_os.txt", 'guest', 'guest', guestHomeDir, aboutOatos);
// AES-256-GCM ciphertext with the 128-bit authentication tag appended.
const rootFlagFile = new FlagFile("root", "noob", rootUserDir, {
    salt: "tbBtP77X4yRk8lUgFghIig==",
    iterations: 210000,
    iv: "IRCzh3IH9quM+Iww",
    ciphertext: "2abfZrdJgpTSsGF1I+71BxCEkxbZWGBjU74gsWQd4zxwDI8gOyVgrfjfPpbniFffL2Jg3pSXPS7D" +
        "IgDk1dwtGhMX5jAA76uzku1kAc/fD1s9C48aYZG09765is/PPUrOtZB6LTedHjO1Kl7GlHDAM8Hq" +
        "B/boz3w/eaVSKA/oOY836qZhLmJnDcw8aw2eDXp1B38wqqjcGSk2ChODlCj+/Fx9LnD8kAg6xaMD" +
        "1ohnnKNy6F8aKyAOrws7g/DzwVeY/vLvzYhL9M9gG4al6kOcSLYA73g9f04793UmYhrC/MPCQpCm" +
        "ZOvnudueFh5fmRkLIfwhhf3okPC1q5ervz0JGLLuKEQWeJmaZldr36AZTUl6binzEM91sg89Nv3u" +
        "v+UG7uEFFBuR3mr1GaZr/uOOmm3Z8WVDHO6M4JsM9H/rLtwN2t6zNy24ze6ZUAQe++GqioNhWsUw" +
        "XD8Rvg/B43/Y0XgwzuDT+u7Qzlc3YYe7waQ0hh9ZwLM6D+gnkw=="
});
const cerealHome = new Directory("cereal", "cereal", "cereal", homeDir);
const cerealFlagFile = new FlagFile("cereal", "cereal", cerealHome, {
    salt: "g/J9XLcXwP0TW/Pib6+8jQ==",
    iterations: 210000,
    iv: "z62GpTp1G0mQilSm",
    ciphertext: "i4MNg6ekDQvgDSkf6BTZAcR0xTZNNS0gmnTf3JRuR5vq/rW8XXlGXcxfrxvIMUer/wOgpy70GmlZ" +
        "WWFENr1reC4oQLmsPm+DBVD7wLyjCZ8pzgToybx8S6lIA+tj1mRTN7bKrN6sD80xQRQ4GJsjGzN3" +
        "bLkrom4jP16G98qcrKbTlebnR5d80eX19l6HmgDEdZJ494We4bVjuac+iNSryyuCCEZphDRqd1tx" +
        "xlBMvOQ0H706rJQ8+91JosHDUoJoBbpUtb3NLVGpTvX1hrOZfw+h+bo+G6Bm8E+xIpJ49+Q7/aVw" +
        "XZIVLNsuETtzwldRmfAU1xlIcxQztct59XW3ERL4Jk5PMAFs3lPgB3t9Od3PZ2Vp2AS1iXVzu/xK" +
        "Y+IFhpTDXCvsEL5OEf8qbAM4t396OPUZHJbJjrX0cBqeG3wWkCnogBQ8xh/H4tCO0B/YQOfyuzfw" +
        "DEuYPDftWdWLgxhsSPJ06g7SSLJ9TL+/TDUnRLwSpOLP1ZXdReTHOdn2vXc2jXx0sUHBTFek6S/h" +
        "znxvcBrKFPEm18cszikWq9hd5jVZaTzkoOIcPRfMKU/bpPs2lvuck4cnYJcnq8tL+mkmB7hvCnCD" +
        "AW/DByhlJ3oFi4lA1gv4nMAsJ1+LF7SNY9ZX8AMymJjpbz/FFkJ4uEuDjbZwgObitBVwY81t+N2T" +
        "6wFZjmH8jdFDobrrcg9OBX37yVGqLP1XC6bmooTVx+5Yzs72GIDL8XSGlHeKS5HcWLxmSznJVj+r" +
        "TWs9X7Fa1M9fBFUEeN5YBbOpa/nOhY4wzxwLeTUU5lDQ6EqpBh1iB85mjBeYWcUJoQoyHTiIdyU5" +
        "gACVoDAAgu/gbM+TPaZK9nylNTG06BoYh0s4bSJEFF5kMy6RUTH9UxvrWjW3H79JQzpu"
});
const privateDirectories = new Set([rootUserDir, cerealHome]);
const cerealDigest = "5f6847010983095aafe689e52f3a0c31e739277f7a29f0535aa6a93f0a03fd8e";

const usr = new Directory("usr", "root", "root", rootDir);
const local = new Directory("local", "root", "root", usr);
const bin = new Directory("bin", "root", "root", local);
const share = new Directory("share", "root", "root", usr);
const oatpatrolData = new Directory("oatpatrol", "root", "root", share);
const avatarDirectory = new Directory("avatars", "root", "root", oatpatrolData);
const oatpatrolBinary = new ContentFile("oatpatrol", "root", "cereal", bin, oatpatrolExecutableText);
const oatpatrolAvatars = new Map([
    ["cat", new ContentFile("cat", "root", "root", avatarDirectory, catAvatarArt)],
    ["duck", new ContentFile("duck", "root", "root", avatarDirectory, duckAvatarArt)],
    ["dog", new ContentFile("dog", "root", "root", avatarDirectory, dogAvatarArt)]
]);
new ContentFile("oatpatrol.txt", "cereal", "cereal", cerealHome, oatpatrolGuide);

const factsRepo = new Directory("cooloatfacts", "guest", "guest", tmpDir);
const gidMetadata = new Directory(".gid", "guest", "guest", factsRepo);
const factsHistory = new Map([
    ["03", {
        message: "Update the welcome fact",
        contentBase64: "Um9sbGVkIG9hdHMgYXJlIHN0ZWFtZWQgYmVmb3JlIHRoZXkncmUgZmxhdHRlbmVkLgo="
    }],
    ["02", {
        message: "Remove saved demo credentials",
        contentBase64: "IyBjb29sb2F0ZmFjdHMgTU9URCB1cGRhdGVyCk9BVE9TX0hPU1Q9bG9jYWxob3N0CkZBQ1RTX0ZJTEU9ZmFjdHMudHh0CgojIENlbnNvcmVkIGNyZWRlbnRpYWxzISBUaGUgdXBkYXRlciBub3cgYXNrcyBmb3IgYSBsb2dpbi4KT0FUT1NfVVNFUj0KT0FUT1NfUEFTU1dPUkQ9Cg=="
    }],
    ["01", {
        message: "Configure the demo connection",
        contentBase64: "IyBjb29sb2F0ZmFjdHMgTU9URCB1cGRhdGVyCk9BVE9TX0hPU1Q9bG9jYWxob3N0CkZBQ1RTX0ZJTEU9ZmFjdHMudHh0Ck9BVE9TX1VTRVI9Y2VyZWFsCk9BVE9TX1BBU1NXT1JEPSdVbmhhY2thYmxlT2F0c1Bhc3MhMTIzJwo="
    }]
]);

new ContentFile("README.md", "guest", "guest", factsRepo, factsReadme);
const refreshScript = new ContentFile("refresh.sh", "guest", "guest", factsRepo, factsRefreshScript);
new ContentFile("oatbrief.conf", "guest", "guest", factsRepo, factsConfig);
new ContentFile("facts.txt", "guest", "guest", factsRepo, oatFact + "\n");
const answerFile = new ContentFile("meaning_of_life.txt", 'root', 'noob', varDir, answer);

document.addEventListener('DOMContentLoaded', function() {

    let currentWorkingDir = guestHomeDir;
    let user = "guest";
    const accounts = [];
    const input = document.getElementById(elementInput);
    let pendingAccount = null;
    let choosingAvatar = false;
    let highscoreAvatar = null;
    const cabinetRecord = 20;
    let highscore = cabinetRecord;
    let qualifyingScore = 0;
    let rootFlagKey = null;
    let submitting = false;


    document.getElementsByTagName('form')[0].onsubmit = async function(evt) {
        evt.preventDefault();
        if (submitting) return;
        submitting = true;
        try {
            await process();
        } catch (error) {
            console.error(error);
            printText(error.message);
        } finally {
            submitting = false;
        }
    };

    const commandHandlers = {
        'HELP': help,
        'Help': help,
        'help': help,
        'whoami': whoami,
        'id': id,
        'pwd': pwd,
        'clear': clear,
        'motd': motd,
        'hash': hash,
        'gid': gid,
        'sh': showScriptHint,
        'ls': listDir,
        'list': listDir,
        'cat': cat,
        'cd': changeDir,
        'su': switchAccount,
        'oatpatrol': startOatpatrol,
        'exit': exitAccount
    };

    var process = async function() {
        const inputText = input.value.trim();
        if (pendingAccount) {
            clearInput();
            await finishSwitch(inputText);
            return;
        }
        if (choosingAvatar) {
            clearInput();
            await chooseOatpatrolAvatar(inputText);
            return;
        }
        
        // nothing to do
        if(!inputText) return;

        const args = inputText.split(/\s+/);

        // nothing to do
        if(args.length < 1) return;

        const command = args[0];
        console.log("command", command);
        console.log(args);

        printText("> " + String(inputText));
        clearInput();
        await runcmd(command, args);
    }

    /**
     * Command Handlers
     */

    var runcmd = function(command, argu) {
        console.log("runcmd", command, argu);

        if (command === "/usr/local/bin/oatpatrol" || command === "./oatpatrol") {
            const file = resolvePath(command);
            if (file === undefined) return;
            if (file === oatpatrolBinary) return startOatpatrol(argu);
        }

        if (command.endsWith("/refresh.sh") || command === "refresh.sh") {
            return showScriptHint([command, command]);
        }

        if(commandHandlers.hasOwnProperty(command))
            return commandHandlers[command](argu);
        
        else
            printText("" + command + ": command not found");
    }

    function whoami() {
        printText(user);
    }

    function pwd() {
        printText(currentWorkingDir.getPathString());
    }

    function help() {
        printText(helpMessage);
    }

    function clear() {
        document.getElementById(elementOutput).innerHTML = '';
    }

    function id() {
        const groups = user === "guest" ? ["guest", "noob"] : [user];
        let res = [];
        for(let group of groups) {
            res.push( "(" + group +")" );
        }
        printText(res.join());
    }

    function motd() {
        printText(banner);
    }

    function gid(args) {
        if (currentWorkingDir !== factsRepo) {
            printText("gid: you are not currently in a gid repository");
            return;
        }
        if (args.length === 2 && args[1] === "log") {
            printText(Array.from(factsHistory, ([id, revision]) => id + "  " + revision.message).join("\n"));
            return;
        }
        if (args.length === 3 && args[1] === "show") {
            const revision = factsHistory.get(args[2]);
            printText(revision
                ? new TextDecoder().decode(decodeBase64(revision.contentBase64))
                : "gid: revision not found.");
            return;
        }
        printText("Usage: gid log or gid show <commit-id>");
    }

    function showScriptHint(args) {
        const path = args[1];
        const file = path ? resolvePath(path) : null;
        if (file === undefined) return;
        if (file !== refreshScript) {
            printText("Usage: sh refresh.sh");
            return;
        }
        printText("This OatOS terminal displays shell scripts as source.\nTry: cat " + path);
    }

    function switchAccount(args) {
        const target = args[1];
        if (args.length !== 2 || target !== "cereal") {
            printText("Usage: su <user>");
            return;
        }
        if (user !== "guest") {
            printText("This account switch is unavailable from your current session.");
            return;
        }
        pendingAccount = target;
        input.type = "password";
        printText("Enter the code for " + target + ":");
    }

    async function finishSwitch(code) {
        const target = pendingAccount;
        pendingAccount = null;
        input.type = "text";
        if (await sha256(code) !== cerealDigest) {
            printText("Account switch failed.");
            return;
        }
        const flagKey = await deriveFlagKey(code, rootFlagFile.encryptedFlag);
        await cerealFlagFile.unlock(code);
        rootFlagKey = flagKey;
        accounts.push({ user, directory: currentWorkingDir });
        user = target;
        currentWorkingDir = cerealHome;
        printText("Signed in as " + user + ".");
    }

    function exitAccount() {
        const previous = accounts.pop();
        if (!previous) {
            printText("You're already in the guest session.");
            return;
        }
        cerealFlagFile.lock();
        rootFlagKey = null;
        resetOatpatrolScore();
        user = previous.user;
        currentWorkingDir = previous.directory;
        printText("Returned to " + user + ".");
    }

    function startOatpatrol(args) {
        if (user !== oatpatrolBinary.getGroup()) {
            printText("Permission denied");
            return;
        }
        if (args.length === 2 && args[1] === "scores") {
            showOatpatrolScore();
            return;
        }
        if (args.length === 2 && args[1] === "reset") {
            resetOatpatrolScore();
            printText("Oatpatrol high score reset. Cabinet record: " + cabinetRecord + ".");
            return;
        }
        if (args.length !== 1) {
            printText("Usage: oatpatrol [scores|reset]");
            return;
        }
        playOatpatrol(input.closest(".pseudo-terminal"), highscore, finishOatpatrol);
    }

    function resetOatpatrolScore() {
        highscoreAvatar = null;
        highscore = cabinetRecord;
        qualifyingScore = 0;
    }

    function finishOatpatrol(score) {
        input.focus();
        if (score === null) {
            printText("Oatpatrol closed.");
            return;
        }
        if (score <= highscore) {
            printText("Oatpatrol score: " + score + ". Beat " + highscore + " to choose an avatar. Run oatpatrol to retry.");
            return;
        }
        qualifyingScore = score;
        choosingAvatar = true;
        printText("You reached a new highscore!!!\nSelect your highscore avatar.\nType one of these options:\n\n" +
            [...oatpatrolAvatars.keys()].join("\n") + "\n\nType cancel to return to the shell.");
    }

    async function chooseOatpatrolAvatar(choice) {
        if (choice === "cancel") {
            choosingAvatar = false;
            printText("Returned to the shell.");
            return;
        }
        const mascot = oatpatrolAvatars.get(choice);
        if (mascot) {
            highscoreAvatar = mascot.getContent();
        } else if (choice === "/root/flag.txt") {
            // Scripted CTF outcome. Other paths use ordinary shell permissions.
            highscoreAvatar = await rootFlagFile.renderWithKey(rootFlagKey);
        } else {
            const content = readTextFile(choice);
            if (content === undefined) return;
            highscoreAvatar = content;
        }
        choosingAvatar = false;
        highscore = qualifyingScore;
        showOatpatrolScore();
        printText("Returned to the terminal.");
    }

    function showOatpatrolScore() {
        printText(highscoreAvatar !== null ? "OATPATROL HIGHSCORE\n\ncereal  " + highscore + "\n\n" + highscoreAvatar : "Cabinet record: " + cabinetRecord);
    }

    async function hash(argu) {
        if(argu.length < 2) {
            printText("Error: missing argument [input]");
            return;
        }
        printText(await sha256(argu[1]));
    }

    function listDir(args) {
        const options = args.slice(1).filter(arg => arg.startsWith("-")).join("");
        const path = args.slice(1).find(arg => !arg.startsWith("-")) || ".";
        const directory = resolvePath(path);
        if (directory === undefined) return;
        if (!(directory instanceof Directory)) {
            printText("Directory not found");
            return;
        }
        const showHidden = options.includes("a");
        const longFormat = options.includes("l");
        if (showHidden || longFormat) {
            if (showHidden && longFormat) {
                printText(directory.getPathString().slice(0, -1) || "/");
            }
            listDirFull(directory, showHidden);
        } else {
            listDirSimple(directory);
        }
    }

    function listDirFull(dir, showHidden) {
        function makeTD(text) {
            let textNode = document.createTextNode(String(text));
            return makeTDRaw(textNode);
        }

        function makeTDRaw(element) {
            let tableData = document.createElement("td");
            tableData.appendChild(element);
            return tableData;
        }

        const dirFakePermissions = 'drwxr-xr-x';
        const fileFakePermissions = '-rw-r--r--';

        let outputTable = document.createElement("table");
        outputTable.setAttribute("class", "console-dir-table");
        
        const entries = dir.getChildrenArray().filter(child => showHidden || !child.name.startsWith("."));
        const parent = dir.parent || dir;
        const rows = showHidden
            ? [[dir, "."], [parent, ".."], ...entries.map(child => [child, child.name])]
            : entries.map(child => [child, child.name]);

        for (const [child, name] of rows) {
            let tableRow = document.createElement("tr");

            if(child instanceof ContentFile) {
                let permissions = fileFakePermissions;
                if (child === oatpatrolBinary) {
                    permissions = '-rwsr-x---';
                } else if (child.parent === avatarDirectory) {
                    permissions = '-rw-------';
                }
                tableRow.appendChild(makeTD(permissions));
            }
            else if(child instanceof Directory) { 
                let permissions = dirFakePermissions;
                if (child === gidMetadata) {
                    permissions = 'd---------';
                } else if (privateDirectories.has(child)) {
                    permissions = 'drwx------';
                }
                tableRow.appendChild(makeTD(permissions));
            }

            tableRow.appendChild(makeTD( child.getUser() ));
            tableRow.appendChild(makeTD( child.getGroup() ));

            let elementSpan = document.createElement("span");

            if(child instanceof ContentFile) {
                elementSpan.setAttribute("class", "highlight");
            }
            else if(child instanceof Directory) {
                elementSpan.setAttribute("class", "console-dir");
            }

            elementSpan.appendChild(document.createTextNode(name) );
            tableRow.appendChild(makeTDRaw(elementSpan));

            outputTable.appendChild(tableRow);
        }

        printElement(outputTable)
    }

    function listDirSimple(dir) {
        let output = document.createElement("p");
        output.setAttribute("class", "console-dir-container");

        for(const child of dir.getChildrenArray()) {
            if(!child.getName().startsWith('.')) {

                let elementSpan = document.createElement("span");

                if(child instanceof ContentFile) {
                    elementSpan.setAttribute("class", "highlight");
                }
                else if(child instanceof Directory) {
                    elementSpan.setAttribute("class", "console-dir");
                }

                elementSpan.appendChild(document.createTextNode(child.getName()) );
                output.appendChild(elementSpan);
                output.appendChild(document.createElement("br"));
            }
        }

        printElement(output)
    }

    function canEnter(directory) {
        if (directory === gidMetadata) return false;
        return !privateDirectories.has(directory) || user === "root" || directory.user === user;
    }

    function resolvePath(path) {
        let entry = path.startsWith("/") ? rootDir : currentWorkingDir;
        const parts = path.split("/").filter(Boolean);
        if (parts[0] === "~") {
            entry = user === "cereal" ? cerealHome : guestHomeDir;
            parts.shift();
        }

        for (const part of parts) {
            if (!(entry instanceof Directory)) return null;
            if (!canEnter(entry)) {
                printText("Permission denied");
                return undefined;
            }
            if (part === ".") continue;
            entry = part === ".." ? entry.parent || entry : entry.children.get(part);
        }
        if (entry instanceof Directory && !canEnter(entry)) {
            printText("Permission denied");
            return undefined;
        }
        return entry || null;
    }

    function cat(args) {
        if (!args[1]) {
            printText("Usage: cat <file>");
            return;
        }
        const content = readTextFile(args[1]);
        if (content !== undefined) printText(content);
    }

    function readTextFile(path) {
        const file = path ? resolvePath(path) : null;
        if (file === undefined) return;
        if (file?.parent === avatarDirectory || (file === oatpatrolBinary && user !== file.getGroup())) {
            printText("Permission denied");
            return;
        }
        if (!(file instanceof ContentFile)) {
            printText("File not found");
            return;
        }
        return file.getContent();
    }

    function changeDir(args) {
        const directory = resolvePath(args[1] || "~");
        if (directory === undefined) return;
        if (!(directory instanceof Directory)) {
            printText("Directory not found");
            return;
        }
        currentWorkingDir = directory;
        printText("Changed to: " + directory.getPathString());
    }

    var printElement = function(element){
        let parent = document.getElementById(elementOutput);
        parent.appendChild(element);

        //document.getElementById(elementOutput).innerHTML += "<pre>" + content + "</pre>";
        scrollBottom();
    }

    var printText = function(content){
        let newElement = document.createElement('pre');
        let newTextnode = document.createTextNode(String(content));
        newElement.appendChild(newTextnode);

        printElement(newElement);
    }

    // Clear text input
    var clearInput = function(){
        document.getElementById(elementInput).value = "";
    }
  
    // Scroll to the bottom of the results div
    var scrollBottom = function(){
        let terminalResultsDiv = document.getElementById(elementOutput);
        terminalResultsDiv.scrollTop = terminalResultsDiv.scrollHeight;
    }

    // print banner
    motd();

    // Get the focus to the text input to enter a word right away.
    document.getElementById(elementInput).focus();
});

function decodeBase64(value) {
    return Uint8Array.from(atob(value), character => character.charCodeAt(0));
}

async function deriveFlagKey(code, { salt, iterations }) {
    const subtle = globalThis.crypto.subtle;
    const password = await subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey(
        { name: "PBKDF2", hash: "SHA-256", salt: decodeBase64(salt), iterations },
        password,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
    );
}

async function decryptFlag(key, { iv, ciphertext }) {
    const plaintext = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: decodeBase64(iv) }, key, decodeBase64(ciphertext)
    );
    return new TextDecoder().decode(plaintext);
}

async function sha256(value) {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
        throw new Error("SHA-256 requires HTTPS or a localhost preview.");
    }

    const data = new TextEncoder().encode(value);
    const digest = await subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

})();
