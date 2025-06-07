'use strict';

function playOatpatrol(terminal, record, onFinish) {
    const width = 480;
    const height = 520;
    const shipY = 480;
    const shipSpeed = 280;
    const waveDuration = 8;
    const damageDuration = 0.45;
    const screen = document.createElement("section");
    screen.className = "oatpatrol-screen";
    screen.tabIndex = -1;
    screen.setAttribute("aria-label", "Oatpatrol arcade");
    const panel = document.createElement("div");
    panel.className = "oatpatrol-panel";
    const title = document.createElement("h2");
    title.textContent = "OATPATROL";
    const hud = document.createElement("p");
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    canvas.setAttribute("aria-label", "Oatpatrol space shooter");
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("Oatpatrol requires Canvas 2D.");
    const controls = document.createElement("div");
    controls.className = "oatpatrol-controls";
    const keys = document.createElement("p");
    keys.textContent = "Hold ← / → to steer · Space to fire · Esc to close";
    keys.setAttribute("role", "status");
    panel.append(title, hud, canvas, controls, keys);
    screen.append(panel);

    const enemies = [];
    const shots = [];
    const heldKeys = new Set();
    const heldPointers = new Map();
    let shipX = width / 2;
    let score = 0;
    let hull = 3;
    let impact = null;
    let elapsed = 0;
    let previousTime = null;
    let frame = null;
    let wave = 1;
    let spawnedThisWave = 0;
    let cooldown = 0;
    let running = false;
    let result = null;

    function button(label, action) {
        const control = document.createElement("button");
        control.type = "button";
        control.textContent = label;
        control.addEventListener("click", action);
        controls.append(control);
        return control;
    }

    const launch = button("Start mission", () => {
        if (result === null) start();
        else finish();
    });
    const left = button("← Left", event => {
        if (event.detail === 0 && running) move(-20);
    });
    const fireButton = button("Fire", () => {
        if (running) fire();
    });
    const right = button("Right →", event => {
        if (event.detail === 0 && running) move(20);
    });
    const end = button("End run", () => conclude("Run ended."));
    end.hidden = true;
    button("Close", finish);

    for (const [control, key] of [[left, "ArrowLeft"], [right, "ArrowRight"], [fireButton, " "]]) {
        control.addEventListener("pointerdown", event => {
            if (!running || event.button !== 0) return;
            control.setPointerCapture(event.pointerId);
            heldPointers.set(event.pointerId, key);
        });
        control.addEventListener("lostpointercapture", event => {
            heldPointers.delete(event.pointerId);
        });
    }

    function finish() {
        cancelAnimationFrame(frame);
        screen.remove();
        terminal.classList.remove("oatpatrol-active");
        onFinish(result);
    }

    function start() {
        if (running) return;
        running = true;
        launch.hidden = true;
        end.hidden = false;
        screen.focus();
        frame = requestAnimationFrame(tick);
    }

    function move(distance) {
        shipX = Math.max(16, Math.min(width - 16, shipX + distance));
    }

    function fire() {
        if (cooldown > 0) return;
        shots.push({ x: shipX, y: shipY - 14 });
        cooldown = 0.23;
    }

    function tick(now) {
        const step = previousTime === null ? 0 : Math.min((now - previousTime) / 1000, 0.05);
        previousTime = now;
        elapsed += step;
        if (hull === 0) {
            if (elapsed - impact.time >= damageDuration) {
                conclude("Ship lost.");
                return;
            }
            draw();
            frame = requestAnimationFrame(tick);
            return;
        }
        cooldown -= step;
        const activeKeys = new Set([...heldKeys, ...heldPointers.values()]);
        const direction = Number(activeKeys.has("ArrowRight")) - Number(activeKeys.has("ArrowLeft"));
        move(direction * shipSpeed * step);
        if (activeKeys.has(" ")) fire();

        const currentWave = Math.floor(elapsed / waveDuration) + 1;
        if (currentWave !== wave) {
            wave = currentWave;
            spawnedThisWave = 0;
        }
        const enemiesPerWave = wave + 4;
        const timeInWave = elapsed - (wave - 1) * waveDuration;
        while (spawnedThisWave < enemiesPerWave &&
               timeInWave >= 0.5 + spawnedThisWave * (waveDuration - 1) / enemiesPerWave) {
            const x = 24 + (216 + (wave - 1) * 179 + spawnedThisWave * 137) % (width - 48);
            enemies.push({ x, y: -20 });
            spawnedThisWave++;
        }
        for (const enemy of enemies) {
            enemy.y += 140 * step;
        }
        for (const shot of shots) {
            shot.y -= 480 * step;
            const target = enemies.find(enemy => !enemy.hit && Math.abs(enemy.x - shot.x) < 15 &&
                Math.abs(enemy.y - shot.y) < 18);
            if (target) {
                target.hit = true;
                shot.hit = true;
                score += 10;
            }
        }
        for (const enemy of enemies) {
            if (!enemy.hit && Math.abs(enemy.x - shipX) < 24 && Math.abs(enemy.y - shipY) < 16) {
                enemy.hit = true;
                hull = Math.max(0, hull - 1);
                impact = { x: shipX, time: elapsed };
            }
        }
        for (let index = enemies.length - 1; index >= 0; index--) {
            if (enemies[index].hit || enemies[index].y > height + 20) enemies.splice(index, 1);
        }
        for (let index = shots.length - 1; index >= 0; index--) {
            if (shots[index].hit || shots[index].y < 0) shots.splice(index, 1);
        }
        draw();
        frame = requestAnimationFrame(tick);
    }

    function conclude(reason) {
        if (!running) return;
        running = false;
        result = score;
        cancelAnimationFrame(frame);
        heldKeys.clear();
        heldPointers.clear();
        draw();
        keys.textContent = reason + (score > record ? " New high score!" : " Beat " + record + " to qualify.");
        for (const control of [left, fireButton, right, end]) control.hidden = true;
        launch.textContent = score > record ? "Choose avatar" : "Return to terminal";
        launch.hidden = false;
        launch.focus();
    }

    function outline(x, y, points, angle = 0) {
        ctx.save();
        ctx.translate(x, y);
        ctx.rotate(angle);
        ctx.beginPath();
        ctx.moveTo(...points[0]);
        for (const point of points.slice(1)) ctx.lineTo(...point);
        ctx.closePath();
        ctx.stroke();
        ctx.restore();
    }

    function draw() {
        const status = "Score " + score + "  /  Record " + record + "  /  Wave " + wave + "  /  Hull " + hull + "/3";
        if (hud.textContent !== status) hud.textContent = status;
        ctx.clearRect(0, 0, width, height);
        ctx.lineWidth = 1.5;
        ctx.strokeStyle = "#f4f4f4";

        ctx.globalAlpha = 0.32;
        for (let i = 0; i < 29; i++) {
            const x = (i * 97 + 35) % width;
            const y = (i * 53 + elapsed * (35 + i % 4 * 18)) % height;
            ctx.strokeRect(x, y, 1, i % 3 + 1);
        }
        for (const [index, x] of [44, 431].entries()) {
            const y = (elapsed * 110 + index * 420 + 80) % 780 - 120;
            outline(x, y, [[-17, -5], [-9, -18], [7, -16], [19, -2], [12, 16], [-5, 18], [-19, 6]], elapsed * 0.55 + index);
        }
        ctx.globalAlpha = 1;

        for (const enemy of enemies) {
            outline(enemy.x, enemy.y, [[-14, -8], [-6, -3], [0, -9], [6, -3], [14, -8], [10, 8], [-10, 8]]);
        }
        for (const shot of shots) ctx.strokeRect(shot.x, shot.y, 0, 9);
        if (hull > 0) {
            const hitFlash = impact && elapsed - impact.time < 0.1;
            ctx.lineWidth = hitFlash ? 3 : 1.5;
            outline(shipX, shipY, [[0, -16], [14, 11], [4, 7], [0, 10], [-4, 7], [-14, 11]]);
        }
        if (impact) drawImpact();
    }

    function drawImpact() {
        const progress = (elapsed - impact.time) / damageDuration;
        if (progress >= 1) return;

        const radius = 13 + progress * (hull === 0 ? 39 : 24);
        ctx.save();
        ctx.globalAlpha = 1 - progress;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(impact.x, shipY, radius, 0, Math.PI * 2);
        for (let i = 0; i < 8; i++) {
            const angle = i * Math.PI / 4;
            const x = Math.cos(angle);
            const y = Math.sin(angle);
            ctx.moveTo(impact.x + x * (radius + 4), shipY + y * (radius + 4));
            ctx.lineTo(impact.x + x * (radius + 12), shipY + y * (radius + 12));
        }
        ctx.stroke();
        ctx.restore();
    }

    screen.addEventListener("keydown", event => {
        if (event.key === "Escape") {
            event.preventDefault();
            finish();
            return;
        }
        if (result !== null || !["ArrowLeft", "ArrowRight", " "].includes(event.key)) return;
        if (event.key === " " && event.target !== screen) return;
        event.preventDefault();
        if (!running && event.key === " ") start();
        if (running) heldKeys.add(event.key);
    });
    screen.addEventListener("keyup", event => {
        heldKeys.delete(event.key);
    });
    screen.addEventListener("focusout", () => { heldKeys.clear(); });
    terminal.append(screen);
    terminal.classList.add("oatpatrol-active");
    screen.focus();
    draw();
}
