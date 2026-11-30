// The pinned Rhino shares Context.iterating between the object and array
// printers. Objects stay visited for the whole traversal; arrays leave on exit.
(function (install, isArray, isObject, numberText, keyStyle, unsupported) {
    "use strict";
    const apply = Reflect.apply, charCodeAt = String.prototype.charCodeAt;
    const nativeString = String, nativeNumber = Number, InputTypeError = TypeError;
    const truncate = Math.trunc, primitiveKey = Symbol.toPrimitive;
    const descriptor = Object.getOwnPropertyDescriptor, prototypeOf = Object.getPrototypeOf;
    const keys = Object.keys, WeakSetCtor = WeakSet, has = WeakSet.prototype.has;
    const add = WeakSet.prototype.add, remove = WeakSet.prototype.delete;
    const hex = "0123456789abcdef";
    let visited = null;

    function quote(s, delimiter) {
        let text = delimiter;
        for (let i = 0; i < s.length; i++) {
            const unit = apply(charCodeAt, s, [i]);
            switch (unit) {
            case 8:  text += "\\b"; break;
            case 9:  text += "\\t"; break;
            case 10: text += "\\n"; break;
            case 11: text += "\\v"; break;
            case 12: text += "\\f"; break;
            case 13: text += "\\r"; break;
            case 92: text += "\\\\"; break;
            default:
                if (unit >= 32 && unit < 127) {
                    if (s[i] === delimiter) text += "\\";
                    text += s[i];
                } else {
                    text += unit < 256 ? "\\x" : "\\u" + hex[unit >>> 12] + hex[(unit >>> 8) & 15];
                    text += hex[(unit >>> 4) & 15] + hex[unit & 15];
                }
            }
        }
        return text + delimiter;
    }
    function usesPrinter(value, printer) {
        for (let p = value; p !== null; p = prototypeOf(p)) {
            if (!isArray(p) && !isObject(p)) return false;
            const own = descriptor(p, "toSource");
            if (own) return descriptor(own, "value") !== undefined && own.value === printer;
        }
        return false;
    }
    function element(value, owner) {
        if (value === null) return "null";
        switch (typeof value) {
        case "undefined": return "undefined";
        case "boolean": return value ? "true" : "false";
        case "string": return quote(value, '"');
        case "number": return numberText(value);
        case "bigint": return numberText(nativeNumber(value));
        case "symbol": return nativeString(value);
        case "object":
            if (isArray(value) && usesPrinter(value, arrayPrinter)) return renderArray(value);
            if (isObject(value)) {
                if (usesPrinter(value, objectPrinter)) return renderObject(value);
                // ScriptRuntime.uneval falls back to ordinary string conversion.
                // A null-prototype dictionary without conversion hooks cannot convert.
                if (prototypeOf(value) === null && !descriptor(value, "toSource") &&
                    !descriptor(value, "toString") && !descriptor(value, "valueOf") &&
                    !descriptor(value, primitiveKey)) {
                    throw new InputTypeError("Cannot find default value for object.");
                }
            }
        }
        unsupported(owner + " element");
    }
    function recordProperty(obj, key) {
        for (let p = obj; p !== null; p = prototypeOf(p)) {
            if (!isObject(p) && !isArray(p)) unsupported("Array.prototype.toSource receiver prototype");
            const field = descriptor(p, key);
            if (field) {
                if (!descriptor(field, "value")) unsupported("Array.prototype.toSource receiver accessor");
                return field;
            }
        }
    }
    function recordLength(obj) {
        const field = recordProperty(obj, "length");
        if (!field || field.value === undefined) return 0;
        const n = field.value;
        if (typeof n !== "number") unsupported("Array.prototype.toSource receiver length");
        if (!(n > 0)) return 0;
        return n > 9007199254740991 ? 9007199254740991 : truncate(n);
    }
    function renderArray(array) {
        if (apply(has, visited, [array])) return "[]";
        apply(add, visited, [array]);
        try {
            const record = !isArray(array), length = record ? recordLength(array) : array.length;
            let result = "[", present = true;
            for (let i = 0; i < length; i++) {
                if (i !== 0) result += ", ";
                if (record) {
                    const field = recordProperty(array, i);
                    present = field !== undefined;
                    if (present) result += element(field.value, "Array.prototype.toSource");
                } else {
                    present = i in array;
                    if (present) result += element(array[i], "Array.prototype.toSource");
                }
            }
            return result + (present ? "]" : ", ]");
        } finally {
            apply(remove, visited, [array]);
        }
    }
    function formatKey(key) {
        const index = key >>> 0;
        if (index <= 0x7fffffff && nativeString(index) === key) return key;
        const style = keyStyle(key);
        if (style === "mode") unsupported("Object.prototype.toSource strict-dependent key");
        return style === "bare" ? key : quote(key, "'");
    }
    function renderObject(obj) {
        if (apply(has, visited, [obj])) return "{}";
        apply(add, visited, [obj]);
        const names = keys(obj);
        let result = "{", stringKeys = 0, wide = false;
        for (let i = 0; i < names.length; i++) {
            const key = names[i], index = key >>> 0;
            // Goja enumerates array indices up to 2^32-2 first. Rhino sorts
            // only nonnegative signed int indices before insertion-order keys.
            const jsIndex = index < 0xffffffff && nativeString(index) === key;
            if (!jsIndex || index > 0x7fffffff) stringKeys++;
            if (jsIndex && index > 0x7fffffff) wide = true;
            if (wide && stringKeys > 1) unsupported("Object.prototype.toSource wide numeric key order");

            const entry = descriptor(obj, key);
            if (!entry || !descriptor(entry, "value")) unsupported("Object.prototype.toSource accessor");
            if (i) result += ", ";
            result += formatKey(key) + ":" + element(entry.value, "Object.prototype.toSource");
        }
        return result + "}";
    }
    function print(value, array) {
        const outer = visited === null;
        if (outer) visited = new WeakSetCtor();
        try {
            if (array) return renderArray(value);
            const object = renderObject(value);
            return outer ? "(" + object + ")" : object;
        } finally {
            if (outer) visited = null;
        }
    }
    install(Array.prototype, "toSource", 0, function () {
        if (this === null || this === undefined) {
            throw new InputTypeError("Cannot convert " + this + " to an object.");
        }
        if (!isArray(this) && !isObject(this)) unsupported("Array.prototype.toSource receiver");
        return print(this, true);
    });
    install(Object.prototype, "toSource", 0, function () {
        if (!isObject(this) && !isArray(this)) unsupported("Object.prototype.toSource receiver");
        return print(this, false);
    });
    const arrayPrinter = Array.prototype.toSource, objectPrinter = Object.prototype.toSource;
})
