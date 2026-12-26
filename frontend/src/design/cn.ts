import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/** Assemble des classes Tailwind. En cas de conflit, la dernière gagne. */
export function cn(...classes: ClassValue[]) {
  return twMerge(clsx(classes));
}
