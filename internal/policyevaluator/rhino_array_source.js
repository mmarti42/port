// NativeArray.toStringHelper and ScriptRuntime.escapeString in the pinned Rhino.
// Only the built-in array printer and primitive data are used recursively.
(function (install, isScriptArray, numberText, unsupported) {
    "use strict";
    const apply = Reflect.apply, charCodeAt = String.prototype.charCodeAt;
    const nativeString = String, nativeNumber = Number, InputTypeError = TypeError;
    const descriptor = Object.getOwnPropertyDescriptor, prototypeOf = Object.getPrototypeOf;
    const active = new WeakSet(), has = WeakSet.prototype.has, add = WeakSet.prototype.add;
    const remove = WeakSet.prototype.delete, objectPrototype = Object.prototype;
    const hex = "0123456789abcdef";

    function quote(s) {
        let text = '"';
        for (let i = 0; i < s.length; i++) {
            const unit = apply(charCodeAt, s, [i]);
            switch (unit) {
            case 8:  text += "\\b"; break;
            case 9:  text += "\\t"; break;
            case 10: text += "\\n"; break;
            case 11: text += "\\v"; break;
            case 12: text += "\\f"; break;
            case 13: text += "\\r"; break;
            case 34: text += '\\"'; break;
            case 92: text += "\\\\"; break;
            default:
                if (unit >= 32 && unit < 127) {
                    text += s[i];
                } else {
                    text += unit < 256 ? "\\x" : "\\u" + hex[unit >>> 12] + hex[(unit >>> 8) & 15];
                    text += hex[(unit >>> 4) & 15] + hex[unit & 15];
                }
            }
        }
        return text + '"';
    }
    function usesBuiltinPrinter(value) {
        // Inspect ordinary descriptors without invoking a policy's serializer.
        for (let p = value; p !== null; p = prototypeOf(p)) {
            if (p === objectPrototype || !isScriptArray(p)) return false;
            const own = descriptor(p, "toSource");
            if (own) return descriptor(own, "value") !== undefined && own.value === builtin;
        }
        return false;
    }
    function element(value) {
        if (value === null) return "null";
        switch (typeof value) {
        case "undefined": return "undefined";
        case "boolean": return value ? "true" : "false";
        case "string": return quote(value);
        case "number": return numberText(value);
        case "bigint": return numberText(nativeNumber(value));
        case "symbol": return nativeString(value);
        case "object":
            if (isScriptArray(value) && usesBuiltinPrinter(value)) return render(value);
        }
        unsupported("element");
    }
    function render(array) {
        if (apply(has, active, [array])) return "[]";
        apply(add, active, [array]);
        try {
            const length = array.length;
            let result = "[", present = true;
            for (let i = 0; i < length; i++) {
                if (i !== 0) result += ", ";
                present = i in array;
                if (present) result += element(array[i]);
            }
            return result + (present ? "]" : ", ]");
        } finally {
            apply(remove, active, [array]);
        }
    }

    install(Array.prototype, "toSource", 0, function () {
        if (this === null || this === undefined) {
            throw new InputTypeError("Cannot convert " + this + " to an object.");
        }
        if (!isScriptArray(this)) unsupported("receiver");
        return render(this);
    });
    const builtin = Array.prototype.toSource;
})
