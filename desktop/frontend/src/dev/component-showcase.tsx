/*
 * Development-only component showcase. Renders the real production
 * primitives from src/components/ui in every variant/size/state so visual
 * regressions (edge-touching text, uneven padding, broken focus) are
 * caught by eye. Loaded only by showcase.html; never part of the
 * production bundle (src/main.tsx).
 */
import { useState } from "react"
import { createRoot } from "react-dom/client"
import {
  BellIcon,
  ChevronDownIcon,
  FolderIcon,
  KeyRoundIcon,
  LockIcon,
  PlusIcon,
  SearchIcon,
  ShieldIcon,
  Trash2Icon,
} from "lucide-react"

import "../index.css"
import "../features/appearance/fonts.css"
import { AppearanceProvider } from "../features/appearance/provider"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
import { Avatar, AvatarFallback } from "@/components/ui/avatar"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogScroll,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
  InputGroupText,
} from "@/components/ui/input-group"
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp"
import { Label } from "@/components/ui/label"
import {
  NativeSelect,
  NativeSelectOption,
} from "@/components/ui/native-select"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import { Progress } from "@/components/ui/progress"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Slider } from "@/components/ui/slider"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import { Toggle } from "@/components/ui/toggle"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="grid gap-3 rounded-lg border bg-card p-4">
      <h2 className="text-sm font-semibold">{title}</h2>
      {children}
    </section>
  )
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      <span className="w-36 shrink-0 text-xs text-muted-foreground">{label}</span>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  )
}

function Showcase() {
  const [value, setValue] = useState(40)
  const [checked, setChecked] = useState(true)
  const [switched, setSwitched] = useState(true)
  const [toggle, setToggle] = useState(false)
  const [group, setGroup] = useState<string[]>(["grid"])

  return (
    <TooltipProvider>
      <div className="mx-auto grid w-full max-w-4xl gap-4 p-6">
        <header className="grid gap-1">
          <h1 className="text-page-title font-semibold tracking-tight">
            Component showcase
          </h1>
          <p className="text-sm text-muted-foreground">
            Production primitives in every variant, size, and state. Tab
            through the page: focus must be one soft ring, never stacked
            outlines, and nothing may shift size.
          </p>
        </header>

        <Section title="Buttons — variants × sizes">
          {(["default", "outline", "secondary", "ghost", "destructive", "link"] as const).map(
            (variant) => (
              <Row key={variant} label={variant}>
                {(["xs", "sm", "default", "lg"] as const).map((size) => (
                  <Button key={size} variant={variant} size={size}>
                    {variant === "default" ? <PlusIcon data-icon="inline-start" /> : null}
                    {size}
                  </Button>
                ))}
                <Button variant={variant} size="icon" aria-label={`${variant} icon only`}>
                  <BellIcon />
                </Button>
                <Button variant={variant} size="icon-sm" aria-label={`${variant} icon small`}>
                  <BellIcon />
                </Button>
              </Row>
            ),
          )}
          <Row label="states">
            <Button loading>Loading</Button>
            <Button disabled>Disabled</Button>
            <Button disabled variant="outline">
              Disabled outline
            </Button>
            <Button disabled variant="ghost">
              Disabled ghost
            </Button>
          </Row>
        </Section>

        <Section title="Inputs">
          <Row label="default / disabled / invalid">
            <Input placeholder="Placeholder text" className="w-52" />
            <Input placeholder="Disabled" disabled className="w-40" />
            <Input defaultValue="Invalid value" aria-invalid className="w-48" />
          </Row>
          <Row label="icons (InputGroup)">
            <InputGroup className="w-64">
              <InputGroupAddon>
                <SearchIcon />
              </InputGroupAddon>
              <InputGroupInput placeholder="Search" />
              <InputGroupAddon align="inline-end">
                <InputGroupButton size="icon-xs" aria-label="Clear search">
                  <Trash2Icon />
                </InputGroupButton>
              </InputGroupAddon>
            </InputGroup>
            <InputGroup className="w-48">
              <InputGroupInput placeholder="Amount" inputMode="numeric" />
              <InputGroupAddon align="inline-end">
                <InputGroupText>USD</InputGroupText>
              </InputGroupAddon>
            </InputGroup>
          </Row>
          <Row label="textarea">
            <Textarea placeholder="Multiline text" rows={3} className="w-80" />
            <Textarea placeholder="Disabled" disabled rows={2} className="w-48" />
          </Row>
          <Row label="OTP">
            <InputOTP maxLength={4} defaultValue="42">
              <InputOTPGroup>
                {[0, 1, 2, 3].map((index) => (
                  <InputOTPSlot key={index} index={index} />
                ))}
              </InputOTPGroup>
            </InputOTP>
          </Row>
        </Section>

        <Section title="Selects">
          <Row label="default / sm">
            <Select defaultValue="alpha">
              <SelectTrigger className="w-48">
                <SelectValue placeholder="Pick one" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="alpha">Alpha option</SelectItem>
                <SelectItem value="beta">Beta option with a longer label</SelectItem>
                <SelectItem value="gamma" disabled>
                  Gamma (disabled)
                </SelectItem>
              </SelectContent>
            </Select>
            <Select defaultValue="alpha">
              <SelectTrigger size="sm" className="w-40">
                <SelectValue placeholder="Small" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="alpha">Alpha option</SelectItem>
                <SelectItem value="beta">Beta option</SelectItem>
              </SelectContent>
            </Select>
          </Row>
          <Row label="native">
            <NativeSelect className="w-48" defaultValue="alpha" aria-label="Native select">
              <NativeSelectOption value="alpha">Alpha option</NativeSelectOption>
              <NativeSelectOption value="beta">Beta option</NativeSelectOption>
            </NativeSelect>
            <NativeSelect size="sm" className="w-40" defaultValue="alpha" aria-label="Native select small">
              <NativeSelectOption value="alpha">Alpha option</NativeSelectOption>
              <NativeSelectOption value="beta">Beta option</NativeSelectOption>
            </NativeSelect>
          </Row>
        </Section>

        <Section title="Accordion & Collapsible (edge-padding regression case)">
          <Accordion defaultValue={["one"]} className="w-full max-w-xl rounded-lg border">
            <AccordionItem value="one">
              <AccordionTrigger>Advanced configuration</AccordionTrigger>
              <AccordionContent>
                <p className="text-sm text-muted-foreground">
                  Trigger and content keep 12px horizontal padding; the
                  chevron never touches the border.
                </p>
              </AccordionContent>
            </AccordionItem>
            <AccordionItem value="two">
              <AccordionTrigger>Second section with a much longer label to wrap</AccordionTrigger>
              <AccordionContent>
                <p className="text-sm text-muted-foreground">Second panel body.</p>
              </AccordionContent>
            </AccordionItem>
          </Accordion>
          <Collapsible defaultOpen className="w-full max-w-xl rounded-lg border p-0">
            <CollapsibleTrigger>
              Advanced profile or storage routing
              <ChevronDownIcon />
            </CollapsibleTrigger>
            <CollapsibleContent className="grid gap-2 px-3 pb-3">
              <p className="text-xs leading-5 text-muted-foreground">
                Primitive-owned trigger padding (12px sides, 8px top/bottom).
              </p>
            </CollapsibleContent>
          </Collapsible>
        </Section>

        <Section title="Choices">
          <Row label="checkbox">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={checked} onCheckedChange={(v) => setChecked(v === true)} />
              Checked
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox />
              Unchecked
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox indeterminate />
              Indeterminate
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox disabled />
              Disabled
            </label>
          </Row>
          <Row label="radio">
            <RadioGroup defaultValue="one" className="flex gap-4" aria-label="Showcase radio">
              <label className="flex items-center gap-2 text-sm">
                <RadioGroupItem value="one" /> Option one
              </label>
              <label className="flex items-center gap-2 text-sm">
                <RadioGroupItem value="two" /> Option two
              </label>
              <label className="flex items-center gap-2 text-sm">
                <RadioGroupItem value="three" disabled /> Disabled
              </label>
            </RadioGroup>
          </Row>
          <Row label="switch">
            <label className="flex items-center gap-2 text-sm">
              <Switch checked={switched} onCheckedChange={setSwitched} /> On
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Switch size="sm" /> Small off
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Switch disabled /> Disabled
            </label>
          </Row>
          <Row label="toggle">
            <Toggle pressed={toggle} onPressedChange={setToggle}>
              <LockIcon /> {toggle ? "Locked" : "Unlock"}
            </Toggle>
            <Toggle variant="outline" disabled>
              Disabled
            </Toggle>
            <ToggleGroup value={group} onValueChange={setGroup} variant="outline" aria-label="View mode">
              <ToggleGroupItem value="grid">
                <FolderIcon /> Grid
              </ToggleGroupItem>
              <ToggleGroupItem value="list">List</ToggleGroupItem>
            </ToggleGroup>
          </Row>
          <Row label="slider">
            <Slider
              value={value}
              onValueChange={(next) => setValue(Array.isArray(next) ? (next[0] ?? 0) : next)}
              max={100}
              className="w-56"
              aria-label="Showcase slider"
            />
            <span className="text-sm tabular-nums">{value}%</span>
          </Row>
        </Section>

        <Section title="Fields (density-driven gaps)">
          <FieldGroup className="max-w-md">
            <Field>
              <FieldLabel htmlFor="showcase-name">Vault name</FieldLabel>
              <Input id="showcase-name" placeholder="Production" />
              <FieldDescription>Shown in the workspace switcher.</FieldDescription>
            </Field>
            <Field>
              <FieldContent>
                <FieldTitle>Require unlock on start</FieldTitle>
                <FieldDescription>Ask for the passphrase every launch.</FieldDescription>
              </FieldContent>
              <Switch defaultChecked aria-label="Require unlock" />
            </Field>
            <Field data-invalid="true">
              <FieldLabel htmlFor="showcase-code">Recovery code</FieldLabel>
              <Input id="showcase-code" aria-invalid defaultValue="ABC" />
              <FieldError>Recovery code must be 8 characters.</FieldError>
            </Field>
          </FieldGroup>
        </Section>

        <Section title="Overlays">
          <Row label="dialog / alert">
            <Dialog>
              <DialogTrigger render={<Button>Open dialog</Button>} />
              <DialogContent size="md" framed>
                <DialogHeader>
                  <DialogTitle>Dialog with a very long title that must clear the close button</DialogTitle>
                  <DialogDescription>
                    Header and footer stay pinned; only the body scrolls.
                  </DialogDescription>
                </DialogHeader>
                <DialogScroll className="grid gap-3">
                  {Array.from({ length: 8 }, (_, i) => (
                    <p key={i} className="text-sm text-muted-foreground">
                      Scrollable body row {i + 1}. The footer below never
                      scrolls away.
                    </p>
                  ))}
                </DialogScroll>
                <DialogFooter>
                  <Button variant="outline">Cancel</Button>
                  <Button>Save</Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
            <AlertDialog>
              <AlertDialogTrigger render={<Button variant="destructive">Delete vault</Button>} />
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Delete this vault?</AlertDialogTitle>
                  <AlertDialogDescription>
                    This permanently removes the vault colors. This cannot be undone.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Cancel</AlertDialogCancel>
                  <AlertDialogAction variant="destructive">Delete</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          </Row>
          <Row label="sheet / popover / menu">
            <Sheet>
              <SheetTrigger render={<Button variant="outline">Open sheet</Button>} />
              <SheetContent>
                <SheetHeader>
                  <SheetTitle>Sheet title</SheetTitle>
                  <SheetDescription>Body owns the scroll region.</SheetDescription>
                </SheetHeader>
                <SheetBody className="grid gap-2">
                  <p className="text-sm text-muted-foreground">
                    SheetBody aligns with the header padding (16px).
                  </p>
                  <Input placeholder="Field inside sheet" />
                </SheetBody>
                <SheetFooter>
                  <Button>Done</Button>
                </SheetFooter>
              </SheetContent>
            </Sheet>
            <Popover>
              <PopoverTrigger render={<Button variant="outline">Open popover</Button>} />
              <PopoverContent>
                <p className="text-sm">Popover body with 12px internal padding.</p>
              </PopoverContent>
            </Popover>
            <DropdownMenu>
              <DropdownMenuTrigger render={<Button variant="outline">Open menu</Button>} />
              <DropdownMenuContent>
                <DropdownMenuLabel>Actions</DropdownMenuLabel>
                <DropdownMenuItem>
                  <KeyRoundIcon /> Rotate key
                </DropdownMenuItem>
                <DropdownMenuItem>
                  <ShieldIcon /> Verify integrity
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem variant="destructive">
                  <Trash2Icon /> Remove
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </Row>
          <Row label="tooltip">
            <Tooltip>
              <TooltipTrigger render={<Button variant="ghost" size="icon" aria-label="More info"><BellIcon /></Button>} />
              <TooltipContent>Horizontal 12px, vertical 6px padding.</TooltipContent>
            </Tooltip>
          </Row>
        </Section>

        <Section title="Tabs / Table / misc">
          <Tabs defaultValue="fields" className="w-full max-w-xl">
            <TabsList>
              <TabsTrigger value="fields">Fields</TabsTrigger>
              <TabsTrigger value="notes">Notes</TabsTrigger>
              <TabsTrigger value="usage" disabled>
                Usage
              </TabsTrigger>
            </TabsList>
            <TabsContent value="fields" className="pt-3 text-sm text-muted-foreground">
              Tab panel body.
            </TabsContent>
            <TabsContent value="notes" className="pt-3 text-sm text-muted-foreground">
              Notes panel body.
            </TabsContent>
          </Tabs>
          <Table className="max-w-xl">
            <TableHeader>
              <TableRow>
                <TableHead>Credential</TableHead>
                <TableHead>Refs</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              <TableRow>
                <TableCell>Router admin</TableCell>
                <TableCell className="tabular-nums">12</TableCell>
                <TableCell>
                  <Badge>Active</Badge>
                </TableCell>
              </TableRow>
              <TableRow>
                <TableCell>Deploy key</TableCell>
                <TableCell className="tabular-nums">3</TableCell>
                <TableCell>
                  <Badge variant="outline">Locked</Badge>
                </TableCell>
              </TableRow>
            </TableBody>
          </Table>
          <Row label="badges">
            <Badge>Default</Badge>
            <Badge variant="secondary">Secondary</Badge>
            <Badge variant="outline">Outline</Badge>
            <Badge variant="destructive">Denied</Badge>
            <Badge variant="ghost">Ghost</Badge>
          </Row>
          <Row label="progress / skeleton / spinner">
            <Progress value={64} className="w-48" />
            <Skeleton className="h-8 w-24" />
            <Spinner />
            <Avatar>
              <AvatarFallback>RA</AvatarFallback>
            </Avatar>
          </Row>
          <Alert className="max-w-xl">
            <ShieldIcon />
            <AlertTitle>Integrity verified</AlertTitle>
            <AlertDescription>Catalog and revision anchor verified for this vault.</AlertDescription>
          </Alert>
          <div className="grid gap-1.5">
            <Label htmlFor="showcase-plain-label">Plain label + input</Label>
            <Input id="showcase-plain-label" placeholder="Label gap is the density form gap" className="max-w-xs" />
          </div>
        </Section>
      </div>
    </TooltipProvider>
  )
}

createRoot(document.getElementById("root")!).render(
  <AppearanceProvider>
    <Showcase />
  </AppearanceProvider>,
)
