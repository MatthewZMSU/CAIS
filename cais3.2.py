from collections import defaultdict
from dataclasses import dataclass
from json import load, dump
from sys import argv
from typing import List, Set, Literal, LiteralString

from bisect import bisect_left, bisect_right
from pprint import pprint


@dataclass
class Instruction:
    address: str
    hex_dump: str
    text: str
    is_branch: bool
    is_foreign_branch: bool
    foreign_target_address: str
    foreign_target_name: str
    read_regs: list[str]
    read_mem: list[tuple[int, int]]  # TODO: parsed as not tuple
    write_regs: list[str]
    written_mem: list[tuple[int, int]]


class Taint:
    REGISTER_MAPPING = {
        "rax": -10,
        "rbx": -20,
        "rcx": -30,
        "rdx": -40,
        "rbp": -50,
        "rsi": -60,
        "rdi": -70,
        "rsp": -80,
        "r8": -90,
        "r9": -100,
        "r10": -110,
        "r11": -120,
        "r12": -130,
        "r13": -140,
        "r14": -150,
        "r15": -160,
        "rflags": -170,
    }
    REVERSE_REGISTER_MAPPING = {val: key for key, val in REGISTER_MAPPING.items()}

    def __init__(self, left, right):
        self.left = left
        self.right = right

    @classmethod
    def from_register_slice(cls, register_slice: tuple[str, int, int]) -> "Taint":
        return cls(cls.REGISTER_MAPPING[register_slice[0]] + register_slice[1], cls.REGISTER_MAPPING[register_slice[0]] + register_slice[1] + register_slice[2])

    @classmethod
    def from_register_string(cls, register_string: str) -> "Taint":
        return cls.from_register_slice(cls._get_register_address_offset_size(register_string))

    @classmethod
    def from_memory_array(cls, memory_array: tuple[int, int]) -> "Taint":
        return cls(memory_array[0], memory_array[0] + memory_array[1])

    @classmethod
    def from_anything(cls, anything) -> "Taint":
        if isinstance(anything, str):
            try:
                return cls.from_register_string(anything)
            except:
                return cls(-1000, -1000)
        match len(anything):
            case 2:
                return cls.from_memory_array((anything[0], anything[1]))
            case 3:
                return cls.from_register_slice((anything[0], anything[1], anything[2]))
            case _:
                raise ValueError(f"Expected from 2 to 3 arguments, got : {len(anything)}")

    @staticmethod
    def _get_register_address_offset_size(register: str) -> tuple[str, int, int]:  # TODO: cache it
        if not register.isalpha():  # r8+
            size_map = {
                "d": 4,
                "w": 2,
                "b": 1,
            }
            if register[-1].isalpha():
                return register[:-1], 0, size_map[register[-1]]
            return register, 0, 8

        if register.endswith("h"):
            return "r" + register[:-1] + "x", 1, 1
        if register.endswith("l"):
            full_register = "r" + register[:-1]
            if len(full_register) == 2:
                full_register += "x"
            return full_register, 0, 1
        if register.startswith("r"):
            return register, 0, 8
        if register.startswith("e"):
            return "r" + register[1:], 0, 4
        return "r" + register, 0, 2

    def __str__(self):
        return f"Taint({self.left}, {self.right})"

    def __repr__(self):
        return self.__str__()

    def denormalized_form(self) -> List:
        if self.left == self.right == -1000:
            raise TypeError("Cannot denormalize a Taint, since it's helper one")
        if self.left >= 0:  # Memory array
            return [(self.left, self.right - self.left)]

        # Denormalizing register:
        denormalized_left = self.left // 10 * 10
        full_register_name = self.REVERSE_REGISTER_MAPPING[denormalized_left]
        denormalized_form = []
        length = self.right - self.left
        offset = self.left - denormalized_left
        if not full_register_name.isalpha():  # r8+
            if offset > 0:
                denormalized_form.append((full_register_name, offset, length))
            elif length < 2:  # length == 1
                denormalized_form.append(full_register_name + "b")
            elif length < 4:  # length == 2, 3
                denormalized_form.append(full_register_name + "w")
                if length > 2:
                    denormalized_form.append((full_register_name, 2, length - 2))
            elif length < 8:  # length = 4, 5, 6, 7
                denormalized_form.append(full_register_name + "d")
                if length > 4:
                    denormalized_form.append((full_register_name, 4, length - 4))
            else:  # length == 8
                denormalized_form.append(full_register_name)
        elif full_register_name == "rflags":
            if offset > 0:
                denormalized_form.append((full_register_name, offset, length))
            elif length < 2:  # length == 1
                # Not sure if this is possible
                denormalized_form.append((full_register_name, 0, 1))
            elif length < 4:  # length == 2, 3
                denormalized_form.append(full_register_name[1:])
                if length > 2:
                    denormalized_form.append((full_register_name, 2, length - 2))
            elif length < 8:  # length = 4, 5, 6, 7
                denormalized_form.append("e" + full_register_name[1:])
                if length > 4:
                    denormalized_form.append((full_register_name, 4, length - 4))
            else:  # length == 8
                denormalized_form.append(full_register_name)
        elif full_register_name in ("rbp", "rsi", "rdi", "rsp"):
            if offset > 0:
                denormalized_form.append((full_register_name, offset, length))
            elif length < 2:  # length == 1
                denormalized_form.append(full_register_name[1:] + "l")
            elif length < 4:  # length == 2, 3
                denormalized_form.append(full_register_name[1:])
                if length > 2:
                    denormalized_form.append((full_register_name, 2, length - 2))
            elif length < 8:  # length = 4, 5, 6, 7
                denormalized_form.append("e" + full_register_name[1:])
                if length > 4:
                    denormalized_form.append((full_register_name, 4, length - 4))
            else:  # length == 8
                denormalized_form.append(full_register_name)
        else:  # rax, rbx, rcx, rdx
            if offset == 1:
                denormalized_form.append(full_register_name[1:-1] + "h")
                if length > 1:
                    denormalized_form.append((full_register_name, 2, length - 1))
            elif offset > 0:  # de-facto offset >= 2
                denormalized_form.append((full_register_name, offset, length))
            elif length < 2:  # length == 1
                denormalized_form.append(full_register_name[1:-1] + "l")
            elif length < 4:  # length == 2, 3
                denormalized_form.append(full_register_name[1:])
                if length > 2:
                    denormalized_form.append((full_register_name, 2, length - 2))
            elif length < 8:  # length = 4, 5, 6, 7
                denormalized_form.append("e" + full_register_name[1:])
                if length > 4:
                    denormalized_form.append((full_register_name, 4, length - 4))
            else:  # length == 8
                denormalized_form.append(full_register_name)
        return denormalized_form


@dataclass
class Spot:  # TODO: better class name
    step: int
    type: Literal["source", "sink"]
    taint: list[Taint]


class TaintStorage:
    def __init__(self):
        self._taint_data: List[Taint] = []

    def add_taint(self, new_taint: Taint):
        if new_taint.left == new_taint.right == -1000:
            return
        start_index = bisect_left([taint.right for taint in self._taint_data], new_taint.left)
        index = start_index
        new_left, new_right = new_taint.left, new_taint.right
        while index < len(self._taint_data) and self._taint_data[index].left <= new_taint.right:
            left, right = self._taint_data[index].left, self._taint_data[index].right
            new_left = min(new_left, left)
            new_right = max(new_right, right)
            index += 1
        self._taint_data = self._taint_data[:start_index] + [Taint(new_left, new_right)] + self._taint_data[index:]

    def remove_from_taints(self, remove_taint: Taint):
        old_taints = self._taint_data.copy()
        self._taint_data.clear()
        for taint in old_taints:
            left, right = taint.left, taint.right

            if right < remove_taint.left or left > remove_taint.right:  # No intersection
                self._taint_data.append(taint)
            elif left < remove_taint.left <= right <= remove_taint.right:  # Right shrinking
                self._taint_data.append(Taint(left, remove_taint.left))
            elif remove_taint.left <= left <= remove_taint.right < right:  # Left shrinking
                self._taint_data.append(Taint(remove_taint.right, right))
            elif remove_taint.left <= left and right <= remove_taint.right:  # Full shrinking
                pass
            elif left < remove_taint.left and  remove_taint.right < right:  # Division into 2 segments
                self._taint_data.append(Taint(left, remove_taint.left))
                self._taint_data.append(Taint(remove_taint.right, right))
            else:
                raise RuntimeError("WTF is this situation?")

    def is_tainted(self, check_taint: Taint) -> bool:  # don't like signature
        if check_taint.left == check_taint.right == 1000:
            return False
        index = bisect_left([taint.left for taint in self._taint_data], check_taint.right)  # Индекс taint'а, у которого taint.left >= check_taint.right
        if index == 0:
            return False
        return check_taint.left < self._taint_data[index - 1].right and check_taint.right >= self._taint_data[index - 1].left  # last comparison is useless?

    def list_taint_storage(self) -> List:
        taint_storage = []
        for taint in self._taint_data:
            taint_storage.extend(taint.denormalized_form())
        return taint_storage

    def __str__(self):
        return self._taint_data.__str__()


def parse_trace(input_trace_json_filename: str) -> List[Instruction]:
    with open(input_trace_json_filename, "r") as f:
        trace = load(f)
    for i in range(len(trace)):
        instruction = trace[i]
        trace[i] = Instruction(
            address=hex(instruction.get("address"))[2:].zfill(16),
            hex_dump=instruction.get("hexDump"),
            text=instruction.get("text"),
            is_branch=instruction.get("isBranch", False),
            is_foreign_branch=instruction.get("isForeignBranch", False),
            foreign_target_address=instruction.get("foreignTargetAddress", ""),
            foreign_target_name=instruction.get("foreignTargetName", ""),
            read_regs=instruction.get("readRegs", []),
            read_mem=instruction.get("readMem", []),
            write_regs=instruction.get("writeRegs", []),
            written_mem=instruction.get("writtenMem", []),
        )
    return trace


def parse_spots(input_tests_json_filename: str) -> List[Spot]:
    with open(input_tests_json_filename, "r") as f:
        spots = load(f)
    for i in range(len(spots)):
        spot = spots[i]
        spots[i] = Spot(
            step=spot.get("step"),
            type=spot.get("type"),
            taint=[Taint.from_anything(taint) for taint in spot.get("taint", [])],
        )
    return spots


def taint_analysis(trace: List[Instruction], spots: List[Spot], output_json_filename: str):
    fixed_train_data = []
    trace_ind = 0
    taint_data = TaintStorage()
    for spot in spots:
        while trace_ind < spot.step:
            instruction = trace[trace_ind]
            if any(taint_data.is_tainted(Taint.from_anything(reg)) for reg in instruction.read_regs) or any(
                    taint_data.is_tainted(Taint.from_anything(memory)) for memory in instruction.read_mem):
                for el in instruction.write_regs:
                    taint_data.add_taint(Taint.from_anything(el))
                for el in instruction.written_mem:
                    taint_data.add_taint(Taint.from_anything(el))
            elif instruction.text.startswith(("cmov", "mov")):
                for el in instruction.write_regs:
                    taint_data.remove_from_taints(Taint.from_anything(el))
                for el in instruction.written_mem:
                    taint_data.remove_from_taints(Taint.from_anything(el))
            trace_ind += 1

        if spot.type == "source":
            for taint in spot.taint:
                taint_data.add_taint(taint)
        elif spot.type == "sink":
            fixed_train_data.append(
                {
                    "step": spot.step,
                    "answer": taint_data.list_taint_storage(),
                }
            )

    with open(output_json_filename, "w") as f:
        dump(fixed_train_data, f)


def main(input_trace_json_filename: str, input_tests_json_filename: str, output_json_filename: str):
    trace = parse_trace(input_trace_json_filename)
    spots = parse_spots(input_tests_json_filename)

    taint_analysis(trace, spots, output_json_filename)


if __name__ == "__main__":
    main(argv[1], argv[2], argv[3])
