# <small>nlohmann::basic_json_view::</small>back

```cpp
basic_json_view back() const;
```

Returns the last element of an array, the last member value of an object, or the value itself if it is primitive
(as for [`BasicJsonType::back()`](../basic_json/back.md), a primitive value is a range of one element).

## Return value

The last element or member value. For a primitive value (number, string, boolean), the value itself.

## Exception safety

Strong guarantee: there are no changes to the view or the document it refers to.

## Exceptions

Throws [`invalid_iterator.214`](../../home/exceptions.md#jsonexceptioninvalid_iterator214) if the view is
[null](is_null.md) or [discarded](is_discarded.md), or if it is an empty array or object.

As for `BasicJsonType`, with [`JSON_DIAGNOSTICS`](../macros/json_diagnostics.md) the exception names the JSON Pointer
path of the value within the document, and with [`JSON_DIAGNOSTIC_POSITIONS`](../macros/json_diagnostic_positions.md)
its bytes in the source text (when [`materialize()`](materialize.md) sets them).

## Complexity

Constant for a primitive value, an unedited array without subtrees (its elements are adjacent in the index),
or an editable array that uses a growable block of element links. Appending, inserting, or erasing an element
puts an editable array into that layout, so `back()` remains constant even when its elements have subtrees.

Otherwise, linear in the number of array elements or object members: finding the last one requires walking
the variable-size entries. Copying an array into an editable document alone does not guarantee a growable block;
see [Editing](../../features/json_view/editing.md).

## Notes

Unlike [`BasicJsonType::back()`](../basic_json/back.md), which has undefined behavior for an empty array or object,
`back()` throws `invalid_iterator.214` for an empty array, an empty object, a null value, or a discarded view.

## Examples

??? example

    The example below reads only the final status of a build log with `back()`. Even though `back()` can be linear in
    the number of events (unlike [`front()`](front.md), which is constant), it still avoids building a
    `BasicJsonType` value for the events that are not needed.

    ```cpp
    #include <iostream>
    #include <nlohmann/json_view.hpp>
    
    using nlohmann::json_document;
    
    int main()
    {
        // the same build log; back() reads only the final status. It is linear
        // in the number of events (unlike front(), which is constant), but
        // still far less work than materializing the whole array
        json_document log = json_document::parse(R"(["queued", "started", "compiling", "linking", "done"])");
        std::cout << log.root().back().materialize().dump() << '\n';
    
        // an empty log -- back() throws instead of the undefined behavior
        // basic_json::back() has for an empty array
        json_document empty_log = json_document::parse("[]");
        try
        {
            static_cast<void>(empty_log.root().back());
        }
        catch (const nlohmann::json::invalid_iterator& e)
        {
            std::cout << e.what() << '\n';
        }
    }
    
    ```

    Output:

    ```json
    "done"
    [json.exception.invalid_iterator.214] cannot get value
    
    ```

## See also

- [`front`](front.md) - access the first element
- [`BasicJsonType::back`](../basic_json/back.md) - the corresponding function of `basic_json`

## Version history

- Added in version 3.13.0.
