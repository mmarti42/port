// Methods exposed by NativeString, NativeSet and NativeMap in Rhino 1.9.1.
// The closures retain the built-ins used by Rhino's internal collection slots.
(function (install, groupIndex, representation, unsupported, equalFold, roundFloat16, wellFormedText) {
    "use strict";
    install(String.prototype, "equals", 1, function (value) {
        return `${this}` === `${value}`;
    });
    install(String.prototype, "equalsIgnoreCase", 1, function (value) {
        return equalFold(`${this}`, `${value}`);
    });
    install(String, "equalsIgnoreCase", 2, function (receiver, value) {
        return equalFold(`${arguments.length ? receiver : this}`, `${value}`);
    });
    const apply = Reflect.apply, SetCtor = Set, MapCtor = Map, iterator = Symbol.iterator;
    const toPrimitive = Symbol.toPrimitive, intrinsicString = String, InputTypeError = TypeError;
    const trimNumber = String.prototype.trim, sliceNumber = String.prototype.slice;
    const execNumber = RegExp.prototype.exec, parseRadix = parseInt;
    const numericString = /^(?:0([xX])[a-fA-F0-9]+|0([oO])[0-7]+|0([bB])[01]+|[+-]?(?:Infinity|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?))$/;
    function stringNumber(v) {
        const s = apply(trimNumber, v, []);
        if (s === "") return 0;
        // Goja's unary plus accepts additional whitespace, loses the sign
        // of "-00", and rejects long radix literals that Rhino can round.
        const format = apply(execNumber, numericString, [s]);
        if (!format) return NaN;
        if (format[1] || format[2] || format[3]) {
            const base = format[1] ? 16 : format[2] ? 8 : 2;
            return parseRadix(apply(sliceNumber, s, [2]), base);
        }
        const n = +s;
        return n === 0 && s[0] === "-" ? -0 : n;
    }
    function primitive(v) {
        return v === null || (typeof v !== "object" && typeof v !== "function");
    }
    // Preserve user-thrown exceptions and Rhino's catchable conversion errors.
    function primitiveInput(v, hint) {
        if (primitive(v)) return v;
        const hook = v[toPrimitive];
        if (hook !== null && hook !== undefined) {
            if (typeof hook !== "function") {
                throw new InputTypeError(intrinsicString(hook) + " is not a function, it is " + typeof hook + ".");
            }
            const result = apply(hook, v, [hint]);
            if (primitive(result)) return result;
            throw new InputTypeError("Cannot convert object to primitive value.");
        }
        let method = hint === "string" ? v.toString : v.valueOf;
        if (typeof method === "function") {
            const result = apply(method, v, []);
            if (primitive(result)) return result;
        }
        method = hint === "string" ? v.valueOf : v.toString;
        if (typeof method === "function") {
            const result = apply(method, v, []);
            if (primitive(result)) return result;
        }
        throw new InputTypeError("Cannot find default value for object.");
    }
    install(Math, "f16round", 1, function(value) {
        const input = primitiveInput(value, "number");
        if (typeof input === "symbol") throw new InputTypeError("The object is not a number");
        if (typeof input === "bigint") throw new InputTypeError("Cannot convert BigInt to a number");
        return roundFloat16(typeof input === "string" ? stringNumber(input) : +input);
    });
    for (const name of ["isWellFormed", "toWellFormed"]) {
        install(String.prototype, name, 0, function () {
            if (this === null || this === undefined) {
                throw new InputTypeError("String.prototype." + name + " method called on null or undefined");
            }
            const value = primitiveInput(this, "string");
            if (typeof value === "symbol") throw new InputTypeError("The object is not a string");
            return wellFormedText(intrinsicString(value), name === "toWellFormed");
        });
    }
    const sp = Set.prototype, mp = Map.prototype;
    const size = Object.getOwnPropertyDescriptor(sp, "size").get;
    const origHas = sp.has, origAdd = sp.add, erase = sp.delete, entries = sp.values;
    const setNext = Object.getPrototypeOf(apply(entries, new SetCtor(), [])).next;
    const get = mp.get, put = mp.set;
    const push = Array.prototype.push, isInteger = Number.isInteger, floor = Math.floor;
    // NativeSet.add/has and NativeMap.set compare every Java Number (including
    // BigInteger) with negative zero. NativeSet.delete and NativeMap.get/has do not.
    const canonical = value => value === 0n ? 0 : value;
    function has(key) { return apply(origHas, this, [canonical(key)]); }
    function add(key) { return apply(origAdd, this, [canonical(key)]); }
    install(sp, "has", 1, has);
    install(sp, "add", 1, add);
    install(mp, "set", 2, function(key, value) { return apply(put, this, [canonical(key), value]); });
    const brandSize = value => {
        try { return apply(size, value, []); }
        catch (_) { throw new TypeError('"this" is not an instance of class NativeSet'); }
    };
    const object = value => value !== null && (typeof value === "object" || typeof value === "function");
    function requireObject(value) {
        if (!object(value)) throw new TypeError("Expected argument of type object, but instead had type " + typeof value);
    }
    function callable(value, name) {
        if (typeof value !== "function") throw new TypeError(name + " is not a function, it is " + typeof value + ".");
    }
    // Ranger's IteratorLikeIterable snapshots next/return and calls return
    // on exhaustion as well as on early return. On two failures Java preserves
    // the first exception as primary (try-with-resources).
    function visit(source, yieldValue) {
        if (source == null) throw new TypeError('Cannot call method "Symbol(Symbol.iterator)" of ' + source);
        const factory = source[iterator];
        if (typeof factory !== "function") throw new TypeError("Cannot find function Symbol(Symbol.iterator).");
        const iter = apply(factory, source, []);
        if (iter == null) throw new TypeError('Cannot call method "next" of ' + iter);
        const next = iter.next;
        if (next === undefined && (!object(iter) || !("next" in iter))) throw new TypeError("Cannot find function next.");
        if (next === undefined) throw new TypeError("next is not a function, it is string.");
        callable(next, "next");
        const close = iter.return;
        if (close != null && typeof close !== "function")
            throw new TypeError('Cannot call property return in object ' + iter + '. It is not a function, it is "' + typeof close + '".');
        let failed = false;
        try {
            for (;;) {
                const step = apply(next, iter, []);
                requireObject(step);
                if (step.done) return true;
                if (yieldValue(step.value) === false) return false;
            }
        } catch (e) { failed = true; throw e; }
        finally {
            if (close != null) {
                try { apply(close, iter, []); } catch (e) { if (!failed) throw e; }
            }
        }
    }
    function record(other, sizeFirst) {
        requireObject(other);
        const n = other.size, h = other.has, k = other.keys;
        if (n === undefined && !("size" in other)) throw new TypeError("Set-like object must have a 'size' property");
        if (h === undefined && !("has" in other)) throw new TypeError("Set-like object must have a 'has' method");
        if (k === undefined && !("keys" in other)) throw new TypeError("Set-like object must have a 'keys' method");
        function count() {
            if (typeof n === "bigint") throw new TypeError("Cannot convert BigInt to a number");
            const v = +n;
            if (v !== v) throw new TypeError("size is not a number");
            return v === Infinity || v === -Infinity ? 2147483647 : floor(v);
        }
        let otherSize;
        if (sizeFirst) otherSize = count();
        callable(h, "has"); callable(k, "keys");
        if (!sizeFirst) otherSize = count();
        return { size: otherSize, has: value => apply(h, other, [value]), visit: cb => visit(apply(k, other, []), cb) };
    }
    function each(set, cb) {
        // Retrieve the receiver's actual Set entries, independently of its
        // own has/keys/size/Symbol.iterator, like NativeSet.entries.
        const it = apply(entries, set, []);
        for (let step = apply(setNext, it, []); !step.done; step = apply(setNext, it, [])) {
            if (cb(step.value) === false) return false;
        }
        return true;
    }
    function copy(set) {
        const r = new SetCtor();
        each(set, k => { apply(add, r, [k]); });
        return r;
    }
    install(sp, "union", 1, function(other) {
        brandSize(this);
        const r = copy(this), o = record(other, true);
        o.visit(k => { apply(add, r, [k]); });
        return r;
    });
    install(sp, "intersection", 1, function(other) {
        brandSize(this);
        const o = record(other, false), r = new SetCtor();
        if (brandSize(this) <= o.size) each(this, k => { if (o.has(k)) apply(add, r, [k]); });
        else o.visit(k => { if (apply(has, this, [k])) apply(add, r, [k]); });
        return r;
    });
    install(sp, "difference", 1, function(other) {
        brandSize(this);
        const o = record(other, false);
        if (brandSize(this) > o.size) {
            const r = copy(this);
            o.visit(k => { apply(erase, r, [canonical(k)]); });
            return r;
        }
        const r = new SetCtor();
        each(this, k => { if (!o.has(k)) apply(add, r, [k]); });
        return r;
    });
    install(sp, "symmetricDifference", 1, function(other) {
        brandSize(this);
        const o = record(other, true), r = new SetCtor();
        each(this, k => { if (!o.has(k)) apply(add, r, [k]); });
        o.visit(k => { if (!apply(has, this, [k])) apply(add, r, [k]); });
        return r;
    });
    install(sp, "isSubsetOf", 1, function(other) {
        brandSize(this);
        const o = record(other, false);
        return brandSize(this) <= o.size && each(this, k => !!o.has(k));
    });
    install(sp, "isSupersetOf", 1, function(other) {
        brandSize(this);
        // Rhino validates size but always asks for the other argument's keys.
        return record(other, true).visit(k => apply(has, this, [k]));
    });
    install(sp, "isDisjointFrom", 1, function(other) {
        brandSize(this);
        const o = record(other, false);
        return brandSize(this) <= o.size ? each(this, k => !o.has(k)) : o.visit(k => !apply(has, this, [k]));
    });

    install(MapCtor, "groupBy", 2, function(items, cb) {
        if (items == null) throw new TypeError("Map.prototype.groupBy method called on null or undefined");
        callable(cb, typeof cb === "function" ? "" : String(cb));
        const result = new MapCtor();
        // AbstractEcmaObjectOperations first builds a LinkedHashMap with Java
        // equality. NativeMap then inserts the completed groups in that order.
        // A late occurrence of an early group must not overwrite a later group.
        const groups = [], primary = new MapCtor(), doubles = new MapCtor();
        const classify = representation();
        const numberClasses = new MapCtor(), stringClasses = new MapCtor();
        let i = 0;
        visit(items, item => {
            let key = cb(item, groupIndex(i++));
            if (key === 0n || key === 0) key = 0;
            let lookup = key, table = primary;
            if (typeof key === "number" && key !== 0 && isInteger(key)) {
                const kind = classify(key);
                const previous = apply(get, numberClasses, [key]);
                if (previous !== undefined && (!kind || !previous)) unsupported("number");
                apply(put, numberClasses, [key, kind]);
                if (kind === "double") table = doubles;
            } else if (typeof key === "string") {
                const id = classify(key);
                if (id === "builder") unsupported("builder");
                if (typeof id === "symbol") lookup = id;
                else {
                    const previous = apply(get, stringClasses, [key]);
                    if (previous !== undefined && (!id || !previous)) unsupported("string");
                    apply(put, stringClasses, [key, id]);
                }
            }
            let group = apply(get, table, [lookup]);
            if (group === undefined) {
                group = [];
                apply(put, table, [lookup, group]);
                apply(push, groups, [[key, group]]);
            }
            apply(push, group, [item]);
        });
        for (let j = 0; j < groups.length; ++j) apply(put, result, groups[j]);
        return result;
    });
})
