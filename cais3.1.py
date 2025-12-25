from collections import defaultdict
from dataclasses import dataclass
from json import load
from sys import argv
from typing import List, Set


@dataclass
class Instruction:
    address: str
    hex_dump: str
    text: str
    is_branch: bool
    is_foreign_branch: bool
    foreign_target_address: str
    foreign_target_name: str


def print_blocks(label2blocks, edges, output_graph_filename):
    with open(output_graph_filename, "w") as f:
        print("strict digraph {", file=f)
        for label, instructions in label2blocks.items():
            print(f"\"{label}\" [ {'shape = box, ' if instructions else ''}label = \"{label}\\n{'\\n'.join(instruction.text for instruction in instructions)}\" ];", file=f)
        for from_edge, to_edges in edges.items():
            for to_edge in to_edges:
                print(f"\"{from_edge}\" -> \"{to_edge}\"", file=f)
        print("}", file=f)


def parse_blocks(trace: List[Instruction], labels: Set[str]):
    label2blocks = {}  # label -> block
    edges = defaultdict(set)  # label -> set(labels)

    prev_block_label = ""
    cur_block_instructions: List[Instruction] = []
    for instruction in trace:
        if instruction.text == "inc ebp":
            print("HERE!")
        if instruction.address in labels and cur_block_instructions:
            cur_block_label = cur_block_instructions[0].address
            if cur_block_label not in label2blocks:
                label2blocks[cur_block_label] = cur_block_instructions
            if prev_block_label:
                edges[prev_block_label].add(cur_block_label)
            prev_block_label = cur_block_label
            cur_block_instructions = []

        cur_block_instructions.append(instruction)
        if instruction.is_branch:
            cur_block_label = cur_block_instructions[0].address
            if cur_block_label not in label2blocks:
                label2blocks[cur_block_label] = cur_block_instructions
            if prev_block_label:
                edges[prev_block_label].add(cur_block_label)
            prev_block_label = cur_block_label
            cur_block_instructions = []
            if instruction.is_foreign_branch:
                if instruction.foreign_target_name not in label2blocks:
                    label2blocks[instruction.foreign_target_name] = cur_block_instructions
                edges[prev_block_label].add(instruction.foreign_target_name)
                prev_block_label = instruction.foreign_target_name
                cur_block_instructions = []
    return label2blocks, edges


def parse_trace(input_json_filename: str) -> List[Instruction]:
    with open(input_json_filename, "r") as f:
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
        )
    return trace


def get_labels(trace: List[Instruction]) -> Set[str]:
    labels = set()
    make_label = True
    for instruction in trace:
        if make_label:
            labels.add(instruction.address)
            make_label = False
        if instruction.is_branch:
            if instruction.is_foreign_branch:
                labels.add(instruction.foreign_target_name)
            make_label = True
    return labels


def main(input_json_filename: str, output_graph_filename: str):
    trace = parse_trace(input_json_filename)
    labels = get_labels(trace)
    label2blocks, edges = parse_blocks(trace, labels)
    print_blocks(label2blocks, edges, output_graph_filename)


if __name__ == "__main__":
    main(argv[1], argv[2])
