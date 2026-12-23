#ifndef MBSTF_JSON_PATCH_HH
#define MBSTF_JSON_PATCH_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: JSON Patch (IETF RFC 6902) of a JSON document
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * Licensed under the License terms and conditions for use, reproduction, and
 * distribution of 5G-MAG software (the "License").  You may not use this file
 * except in compliance with the License.  You may obtain a copy of the License at
 * https://www.5g-mag.com/reference-tools.  Unless required by applicable law or
 * agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 *
 * See the License for the specific language governing permissions and limitations
 * under the License.
 */

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "common.hh"
#include "openapi/model/CJson.hh"
#include "openapi/model/ModelException.hh"
#include "openapi/model/ProblemCause.hh"

MBSTF_NAMESPACE_START

/** The six operations of a JSON Patch document (IETF RFC 6902) applied to a JSON document, all or none of them.
 *
 * The generated model classes patch themselves, and only with add, replace and remove, one item at a time and in place, so a document whose
 * third item failed was left with its first two applied. JsonPatch works on a copy of the document and hands the copy back when every item
 * applied, so the document that it was given is never changed. A patch document that is not well formed (an item that is not an object, an
 * "op" that is not one of the six, a "path" or "from" that is not a JSON Pointer, a missing "value") and an item that cannot be applied (a
 * path that does not exist, an array index out of range, a "test" that does not hold) are both refused with a ModelException whose cause
 * is INVALID_MSG_FORMAT (HTTP status 400), the status that the specification gives to an error of the client of a request when its table of
 * HTTP status codes has no more specific one.
 *
 * Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.3.5.3.2.
 */
class JsonPatch {
public:
    /** Apply a JSON Patch document to a JSON document.
     *
     * @param document The JSON document to patch. It is not changed.
     * @param patch The JSON Patch document: an array of operation objects, or one operation object, which is taken as an array of one.
     * @return The patched copy of the document.
     * @throw ModelException when the patch document is not well formed or an operation cannot be applied; no operation is then applied.
     */
    static fiveg_mag_reftools::CJson apply(const fiveg_mag_reftools::CJson &document, const fiveg_mag_reftools::CJson &patch)
    {
        using fiveg_mag_reftools::CJson;

        /* both are worked on as copies, with the raw cJSON trees that tell a "value" that is null from one that is missing */
        CJson document_copy(document);
        CJson patch_copy(patch);
        Node doc(document_copy.exportCJSON());
        Node patch_doc(patch_copy.exportCJSON());
        if (!doc) throw failure("The document to patch is not a JSON value", "document");
        if (!patch_doc) throw failure("The JSON Patch document is not a JSON value", "patch");

        if (cJSON_IsObject(patch_doc.get())) {
            applyOperation(doc, patch_doc.get(), 0);
        } else if (cJSON_IsArray(patch_doc.get())) {
            std::size_t index = 0;
            for (const cJSON *operation = patch_doc->child; operation; operation = operation->next, index++) {
                applyOperation(doc, operation, index);
            }
        } else {
            throw failure("A JSON Patch document is an array of operations", "patch");
        }

        return CJson(doc.release());
    };

private:
    struct NodeDeleter {
        void operator()(cJSON *node) const { if (node) cJSON_Delete(node); };
    };
    typedef std::unique_ptr<cJSON, NodeDeleter> Node;
    typedef std::vector<std::string> Pointer;

    static fiveg_mag_reftools::ModelException failure(const std::string &reason, const std::string &parameter)
    {
        return fiveg_mag_reftools::ModelException(reason, "JsonPatch", parameter, fiveg_mag_reftools::ProblemCause::INVALID_MSG_FORMAT);
    };

    static std::string where(std::size_t index)
    {
        return "operation " + std::to_string(index);
    };

    /* The tokens of a JSON Pointer (IETF RFC 6901 clause 3 and 4): the empty pointer is the whole document. */
    static Pointer parsePointer(const std::string &pointer, const std::string &what, std::size_t index)
    {
        Pointer tokens;
        if (pointer.empty()) return tokens;
        if (pointer[0] != '/') throw failure(where(index) + ": the " + what + " \"" + pointer + "\" is not a JSON Pointer", what);
        std::string::size_type start = 1;
        while (true) {
            auto end = pointer.find('/', start);
            std::string raw = pointer.substr(start, end == std::string::npos ? std::string::npos : end - start);
            std::string token;
            for (std::string::size_type i = 0; i < raw.size(); i++) {
                if (raw[i] != '~') {
                    token += raw[i];
                } else if (i + 1 < raw.size() && raw[i + 1] == '0') {
                    token += '~';
                    i++;
                } else if (i + 1 < raw.size() && raw[i + 1] == '1') {
                    token += '/';
                    i++;
                } else {
                    throw failure(where(index) + ": the " + what + " \"" + pointer + "\" has a \"~\" that is not \"~0\" or \"~1\"", what);
                }
            }
            tokens.push_back(std::move(token));
            if (end == std::string::npos) break;
            start = end + 1;
        }
        return tokens;
    };

    /* An array index of a JSON Pointer: digits only and no leading zero, as IETF RFC 6901 clause 4 has it. */
    static bool parseIndex(const std::string &token, std::size_t &index)
    {
        if (token.empty() || token.size() > 9) return false;
        if (token.size() > 1 && token[0] == '0') return false;
        index = 0;
        for (char c : token) {
            if (c < '0' || c > '9') return false;
            index = index * 10 + static_cast<std::size_t>(c - '0');
        }
        return true;
    };

    /* The value that the first tokens of a pointer lead to, or nothing when there is none. */
    static cJSON *resolve(cJSON *root, const Pointer &tokens, std::size_t count)
    {
        cJSON *node = root;
        for (std::size_t i = 0; i < count && node; i++) {
            if (cJSON_IsObject(node)) {
                node = cJSON_GetObjectItemCaseSensitive(node, tokens[i].c_str());
            } else if (cJSON_IsArray(node)) {
                std::size_t index;
                if (!parseIndex(tokens[i], index) || index >= static_cast<std::size_t>(cJSON_GetArraySize(node))) return nullptr;
                node = cJSON_GetArrayItem(node, static_cast<int>(index));
            } else {
                return nullptr;
            }
        }
        return node;
    };

    /* The value that a pointer leads to, which must be there. */
    static cJSON *mustResolve(Node &doc, const Pointer &tokens, const std::string &what, const std::string &pointer, std::size_t index)
    {
        cJSON *node = resolve(doc.get(), tokens, tokens.size());
        if (!node) throw failure(where(index) + ": there is nothing at the " + what + " \"" + pointer + "\"", what);
        return node;
    };

    /* add: a member of an object is set, whether or not it was there, and an item is inserted in an array. */
    static void add(Node &doc, const Pointer &tokens, Node value, const std::string &pointer, std::size_t index)
    {
        if (tokens.empty()) {
            doc = std::move(value);
            return;
        }
        cJSON *parent = resolve(doc.get(), tokens, tokens.size() - 1);
        if (!parent) throw failure(where(index) + ": the parent of the path \"" + pointer + "\" does not exist", "path");
        const std::string &last = tokens.back();
        if (cJSON_IsObject(parent)) {
            if (cJSON_GetObjectItemCaseSensitive(parent, last.c_str())) {
                if (!cJSON_ReplaceItemInObjectCaseSensitive(parent, last.c_str(), value.get())) throw failure(where(index) + ": cannot set \"" + pointer + "\"", "path");
            } else {
                cJSON_AddItemToObject(parent, last.c_str(), value.get());
            }
            value.release();
        } else if (cJSON_IsArray(parent)) {
            const std::size_t size = static_cast<std::size_t>(cJSON_GetArraySize(parent));
            std::size_t position;
            if (last == "-") {
                position = size;
            } else if (!parseIndex(last, position) || position > size) {
                throw failure(where(index) + ": \"" + last + "\" of the path \"" + pointer + "\" is not an index into the array", "path");
            }
            if (position == size) {
                cJSON_AddItemToArray(parent, value.get());
            } else if (!cJSON_InsertItemInArray(parent, static_cast<int>(position), value.get())) {
                throw failure(where(index) + ": cannot insert at \"" + pointer + "\"", "path");
            }
            value.release();
        } else {
            throw failure(where(index) + ": the parent of the path \"" + pointer + "\" is neither an object nor an array", "path");
        }
    };

    /* replace: the value at a path, which must be there, is put in the place of the one that is. */
    static void replace(Node &doc, const Pointer &tokens, Node value, const std::string &pointer, std::size_t index)
    {
        if (tokens.empty()) {
            doc = std::move(value);
            return;
        }
        cJSON *parent = resolve(doc.get(), tokens, tokens.size() - 1);
        const std::string &last = tokens.back();
        bool replaced = false;
        if (parent && cJSON_IsObject(parent)) {
            replaced = cJSON_GetObjectItemCaseSensitive(parent, last.c_str()) &&
                       cJSON_ReplaceItemInObjectCaseSensitive(parent, last.c_str(), value.get());
        } else if (parent && cJSON_IsArray(parent)) {
            std::size_t position;
            replaced = parseIndex(last, position) && position < static_cast<std::size_t>(cJSON_GetArraySize(parent)) &&
                       cJSON_ReplaceItemInArray(parent, static_cast<int>(position), value.get());
        }
        if (!replaced) throw failure(where(index) + ": there is nothing at the path \"" + pointer + "\" to replace", "path");
        value.release();
    };

    /* The value at a path, taken out of the document: it must be there. */
    static Node detach(Node &doc, const Pointer &tokens, const std::string &what, const std::string &pointer, std::size_t index)
    {
        if (tokens.empty()) throw failure(where(index) + ": the whole document cannot be taken out of itself", what);
        cJSON *parent = resolve(doc.get(), tokens, tokens.size() - 1);
        const std::string &last = tokens.back();
        cJSON *taken = nullptr;
        if (parent && cJSON_IsObject(parent)) {
            taken = cJSON_DetachItemFromObjectCaseSensitive(parent, last.c_str());
        } else if (parent && cJSON_IsArray(parent)) {
            std::size_t position;
            if (parseIndex(last, position) && position < static_cast<std::size_t>(cJSON_GetArraySize(parent))) {
                taken = cJSON_DetachItemFromArray(parent, static_cast<int>(position));
            }
        }
        if (!taken) throw failure(where(index) + ": there is nothing at the " + what + " \"" + pointer + "\"", what);
        return Node(taken);
    };

    static std::string stringOf(const cJSON *operation, const char *key, bool required, std::size_t index)
    {
        const cJSON *member = cJSON_GetObjectItemCaseSensitive(operation, key);
        if (!member) {
            if (required) throw failure(where(index) + ": the member \"" + key + "\" is missing", key);
            return std::string();
        }
        if (!cJSON_IsString(member)) throw failure(where(index) + ": the member \"" + key + "\" is not a string", key);
        return std::string(cJSON_GetStringValue(member));
    };

    static Node valueOf(const cJSON *operation, std::size_t index)
    {
        const cJSON *member = cJSON_GetObjectItemCaseSensitive(operation, "value");
        if (!member) throw failure(where(index) + ": the member \"value\" is missing", "value");
        return Node(cJSON_Duplicate(member, 1));
    };

    static void applyOperation(Node &doc, const cJSON *operation, std::size_t index)
    {
        if (!cJSON_IsObject(operation)) throw failure(where(index) + " is not an object", "patch");
        const std::string op = stringOf(operation, "op", true, index);
        const std::string path = stringOf(operation, "path", true, index);
        const Pointer tokens = parsePointer(path, "path", index);

        if (op == "add") {
            add(doc, tokens, valueOf(operation, index), path, index);
        } else if (op == "remove") {
            detach(doc, tokens, "path", path, index);
        } else if (op == "replace") {
            replace(doc, tokens, valueOf(operation, index), path, index);
        } else if (op == "move" || op == "copy") {
            const std::string from = stringOf(operation, "from", true, index);
            const Pointer from_tokens = parsePointer(from, "from", index);
            if (op == "copy") {
                cJSON *source = mustResolve(doc, from_tokens, "from", from, index);
                add(doc, tokens, Node(cJSON_Duplicate(source, 1)), path, index);
            } else if (from != path) {
                /* a value is not moved into a part of itself */
                if (from_tokens.size() < tokens.size() && std::equal(from_tokens.begin(), from_tokens.end(), tokens.begin())) {
                    throw failure(where(index) + ": the \"from\" \"" + from + "\" is a part of the \"path\" \"" + path + "\" that it is moved to", "from");
                }
                Node taken = detach(doc, from_tokens, "from", from, index);
                add(doc, tokens, std::move(taken), path, index);
            } else {
                mustResolve(doc, from_tokens, "from", from, index);
            }
        } else if (op == "test") {
            Node value = valueOf(operation, index);
            cJSON *target = mustResolve(doc, tokens, "path", path, index);
            if (!cJSON_Compare(target, value.get(), 1)) throw failure(where(index) + ": the value at the path \"" + path + "\" is not the value that the test gives", "value");
        } else {
            throw failure(where(index) + ": \"" + op + "\" is not one of add, remove, replace, move, copy and test", "op");
        }
    };
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_JSON_PATCH_HH */
