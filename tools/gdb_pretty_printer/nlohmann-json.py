import gdb
import re

ns_pattern = re.compile(r'nlohmann(::json_abi(?P<tags>\w*)(_v(?P<v_major>\d+)_(?P<v_minor>\d+)_(?P<v_patch>\d+))?)?::(?P<name>.+)')
class JsonValuePrinter:
    "Print a json-value"

    def __init__(self, val):
        self.val = val

    def to_string(self):
        val_type = self.val.type.strip_typedefs()
        if val_type.code == gdb.TYPE_CODE_FLT and val_type.sizeof == 8:
            # the shortest text that is read back as the same double
            return repr(float(self.val))
        return self.val

class OrderedMapPrinter:
    "Print an ordered_map, which is derived from a std::vector of pairs"

    def __init__(self, vector_printer):
        self.vector_printer = vector_printer

    def to_string(self):
        return str(self.vector_printer.to_string()).replace('std::vector', 'nlohmann::ordered_map', 1)

    def children(self):
        for name, element in self.vector_printer.children():
            yield name + '.first', element['first']
            yield name + '.second', element['second']

    def display_hint(self):
        return 'map'

class BinaryPrinter:
    "Print a byte_container_with_subtype, which is derived from the binary type"

    def __init__(self, val, container_printer):
        self.val = val
        self.container_printer = container_printer

    def to_string(self):
        result = str(self.container_printer.to_string())
        if self.val['m_has_subtype']:
            result += " with subtype %d" % int(self.val['m_subtype'])
        return result

    def children(self):
        return self.container_printer.children()

    def display_hint(self):
        return 'array'

def container_printer(val):
    "Get the printer of an object, array, string, or binary value"

    printer = gdb.default_visualizer(val)
    if printer is None:
        # GDB has no printer for the library's own containers, but one for the
        # standard container they are derived from
        m = ns_pattern.fullmatch(str(val.type.strip_typedefs().name))
        name = m.group('name') if m else ''
        if name.startswith(('ordered_map<', 'byte_container_with_subtype<')):
            base_printer = gdb.default_visualizer(val.cast(val.type.strip_typedefs().fields()[0].type))
            if base_printer is not None:
                if name.startswith('ordered_map<'):
                    return OrderedMapPrinter(base_printer)
                return BinaryPrinter(val, base_printer)
    return printer

def json_lookup_function(val):
    if m := ns_pattern.fullmatch(str(val.type.strip_typedefs().name)):
        name = m.group('name')
        if name and name.startswith('basic_json<') and name.endswith('>'):
            m_data = val['m_data']
            m_type = m_data['m_type']
            m = ns_pattern.fullmatch(str(m_type))
            # the type of an uninitialized or corrupted value has no name
            t = m.group('name') if m else None
            prefix = 'detail::value_t::'
            if t and t.startswith(prefix):
                try:
                    union_val = m_data['m_value'][t.replace(prefix, '', 1)]
                    if union_val.type.code == gdb.TYPE_CODE_PTR:
                        return container_printer(union_val.dereference())
                    else:
                        return JsonValuePrinter(union_val)
                except Exception:
                    return JsonValuePrinter(m_type)

gdb.pretty_printers.append(json_lookup_function)
