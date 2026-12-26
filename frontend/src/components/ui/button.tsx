import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";

import { cn } from "../../design/cn";

const button = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-md border font-medium whitespace-nowrap no-underline! transition-colors duration-150 disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      kind: {
        plain: "border-line bg-surface text-ink hover:bg-raised",
        quiet: "text-soft hover:bg-raised hover:text-ink border-transparent",
        primary: "border-transparent bg-[#1f6fc9] text-white hover:bg-[#1a5fae]",
        danger: "border-transparent bg-[#c42f30] text-white hover:bg-[#a92728]",
      },
      size: { normal: "min-h-9 px-3 py-1.5", icon: "size-9" },
    },
    defaultVariants: { kind: "plain", size: "normal" },
  },
);

type Look = VariantProps<typeof button>;

/** Même aspect pour un vrai bouton et pour un lien qui en a l'air. */
export function buttonClass(look?: Look, className?: string) {
  return cn(button(look), className);
}

export function Button({
  kind,
  size,
  type = "button",
  className,
  ...rest
}: ComponentProps<"button"> & Look) {
  return <button type={type} className={buttonClass({ kind, size }, className)} {...rest} />;
}
