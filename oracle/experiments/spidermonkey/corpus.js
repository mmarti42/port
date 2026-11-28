// Runs in the standalone SpiderMonkey shell. The seven fixtures are shared with the Java tests.
const suites = ["direct-eval", "eval-arguments", "eval-declarations",
                "runtime-eval", "static-syntax", "jsr223-policies", "jsr223-bindings"];
const rows = [];

function request(global, user, code, roles, state) {
    // The small fixture adapter deliberately uses ordinary JS strings and arrays.
    const api = {
        getUser: () => user,
        getAction: () => "alice",
        getUserGroups: () => ["staff"],
        isInGroup: group => group === "staff",
        isInRole: role => roles.includes(String(role)),
        getRequestContextAttribute: key => key === "code" ? code : null,
        setResult(value) { state.result = Boolean(value); },
        getResult: () => state.result
    };
    global.ctx = new Proxy(api, {
        get(target, key) {
            if (key === "result") {
                state.used.push("get result");
                return state.result;
            }
            state.used.push(String(key));
            return target[key];
        },
        set(target, key, value) {
            state.used.push("set " + String(key));
            if (key === "result") state.result = Boolean(value);
            else target[key] = value;
            return true;
        }
    });
}

function record(value) {
    if (value === null) return {status: "value", type: "null", value: null};
    const type = typeof value;
    if (type === "undefined" || type === "object" || type === "function") {
        return {status: "value", type};
    }
    if (type === "symbol" || type === "bigint" || (type === "number" && !Number.isFinite(value))) {
        return {status: "value", type, value: String(value)};
    }
    return {status: "value", type, value};
}

function run(source, global, state, asString) {
    state.used.length = 0;
    try {
        const value = evaluate(source, {global});
        const observation = {outcome: record(value)};
        if (asString) observation.actualString = String(value);
        else observation.projectedAllow = typeof value === "boolean" ? value : state.result;
        return observation;
    } catch (error) {
        const outcome = {status: "throw", error: error?.name || typeof error, message: error?.message ?? String(error)};
        // Ranger catches a script exception. Its scalar caller observes Java null,
        // and its policy-condition caller reads the result already stored in ctx.
        return asString ? {outcome, actualString: "null"} : {outcome, projectedAllow: state.result};
    }
}

const roleSnapshot = JSON.parse(read("/fixtures/runtime-roles.json"));
for (const suite of suites) {
    const fixture = JSON.parse(read("/fixtures/" + suite + ".json"));
    for (const [index, row] of fixture.entries()) {
        for (const mode of ["raw", "primitive-ctx"]) {
            const global = newGlobal({newCompartment: true});
            const state = {result: false, used: []};
            if (mode === "primitive-ctx") {
                const user = row.user ?? "alice";
                const roles = suite === "runtime-eval" ? roleSnapshot.rangerRoles
                    .filter(role => role.users.some(member => member.name === user)).map(role => role.name) : [];
                request(global, user, row.code ?? null, roles, state);
            }
            const base = {suite, index, name: row.name, mode};
            if (suite === "jsr223-bindings") {
                for (const [step, source] of row.scripts.entries()) {
                    const result = run(source, global, state, true);
                    rows.push({...base, step, source, ...result, used: [...state.used], rangerString: row.results[step]});
                }
            } else {
                const result = run(row.script, global, state, false);
                rows.push({...base, source: row.script, code: row.code ?? null, ...result,
                           used: [...state.used], rangerAllow: row.allow});
            }
        }
    }
}

if (scriptArgs[0] === "rows") {
    for (const row of rows) print(JSON.stringify(row));
} else {
    print(["suite", "mode", "matched", "total", "Ranger DENY / SM allow", "Ranger ALLOW / SM deny"].join("\t"));
    for (const suite of suites) {
        for (const mode of ["raw", "primitive-ctx"]) {
            const batch = rows.filter(row => row.suite === suite && row.mode === mode);
            if (suite === "jsr223-bindings") {
                const matches = batch.filter(row => row.actualString === row.rangerString).length;
                print([suite, mode, matches, batch.length, "-", "-"].join("\t"));
            } else {
                const allows = batch.filter(row => !row.rangerAllow && row.projectedAllow).length;
                const denies = batch.filter(row => row.rangerAllow && !row.projectedAllow).length;
                print([suite, mode, batch.length - allows - denies, batch.length, allows, denies].join("\t"));
            }
        }
    }
}
